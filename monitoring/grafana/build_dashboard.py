"""Build monitoring/grafana/dashboards/codeguardian.json - the custom CodeGuardian AI dashboard.

    .\\.venv\\Scripts\\python.exe monitoring\\grafana\\build_dashboard.py

Five sections (Grafana rows): Platform Health, Agent Performance, LLM Usage and Cost, PR Gate and Quality,
Errors and Logs. Metrics come from Prometheus (orchestrator /metrics, node-exporter, cAdvisor, alert rules);
log panels from Elasticsearch (ELK stack, docker-compose.elk.yml). Grafana reloads the file within ~30 s
(or restart the grafana container). Editing the JSON by hand works too; this script is just the source.
"""

# ruff: noqa: E501  (dashboard data: PromQL and JSON read better on one line)
from __future__ import annotations

import json
from pathlib import Path

OUT = Path(__file__).resolve().parent / "dashboards" / "codeguardian.json"
PROM = {"type": "prometheus", "uid": "prometheus"}
ES = {"type": "elasticsearch", "uid": "elasticsearch"}
RANGE = "[$__range]"

_next_id = 0
_y = 0
panels: list[dict] = []


def _id() -> int:
    global _next_id
    _next_id += 1
    return _next_id


def row(title: str, description: str = "") -> None:
    global _y
    panels.append(
        {
            "id": _id(),
            "type": "row",
            "title": title,
            "collapsed": False,
            "panels": [],
            "description": description,
            "gridPos": {"x": 0, "y": _y, "w": 24, "h": 1},
        }
    )
    _y += 1


def prom(expr: str, legend: str = "", instant: bool = False, ref: str = "A") -> dict:
    t = {"refId": ref, "datasource": PROM, "expr": expr, "legendFormat": legend or "__auto"}
    if instant:
        t.update({"instant": True, "range": False})
    return t


def total(metric_selector: str) -> str:
    """Count in the selected time range; 0 instead of "No data"."""
    return f"round(sum(increase({metric_selector}{RANGE}))) or vector(0)"


def panel(kind: str, title: str, desc: str, targets: list[dict], x: int, w: int, h: int, **extra) -> dict:
    p = {
        "id": _id(),
        "type": kind,
        "title": title,
        "description": desc,
        "datasource": targets[0]["datasource"],
        "targets": targets,
        "gridPos": {"x": x, "y": _y, "w": w, "h": h},
    }
    p.update(extra)
    panels.append(p)
    return p


def stat(title, desc, expr, x, w=4, unit="none", color="blue", thresholds=None, decimals=0, mappings=None):
    steps = thresholds or [{"color": color, "value": None}]
    return panel(
        "stat",
        title,
        desc,
        [prom(expr, instant=True)],
        x,
        w,
        4,
        fieldConfig={
            "defaults": {
                "unit": unit,
                "decimals": decimals,
                "mappings": mappings or [],
                "thresholds": {"mode": "absolute", "steps": steps},
                "color": {"mode": "thresholds"},
            },
            "overrides": [],
        },
        options={
            "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
            "colorMode": "background",
            "graphMode": "none",
            "textMode": "value",
            "justifyMode": "center",
        },
    )


def gauge(title, desc, expr, x, w=4, h=5):
    return panel(
        "gauge",
        title,
        desc,
        [prom(expr, instant=True)],
        x,
        w,
        h,
        fieldConfig={
            "defaults": {
                "unit": "percent",
                "min": 0,
                "max": 100,
                "decimals": 0,
                "thresholds": {
                    "mode": "absolute",
                    "steps": [
                        {"color": "green", "value": None},
                        {"color": "orange", "value": 70},
                        {"color": "red", "value": 85},
                    ],
                },
            },
            "overrides": [],
        },
        options={
            "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
            "showThresholdMarkers": True,
        },
    )


def series(title, desc, targets, x, w=12, h=8, unit="none", stack=False):
    return panel(
        "timeseries",
        title,
        desc,
        targets,
        x,
        w,
        h,
        fieldConfig={
            "defaults": {
                "unit": unit,
                "custom": {
                    "drawStyle": "line",
                    "lineWidth": 2,
                    "fillOpacity": 15,
                    "spanNulls": True,
                    "showPoints": "auto",
                    "stacking": {"mode": "normal" if stack else "none", "group": "A"},
                },
            },
            "overrides": [],
        },
        options={
            "legend": {"displayMode": "table", "placement": "right", "calcs": ["lastNotNull", "max"]},
            "tooltip": {"mode": "multi", "sort": "desc"},
        },
    )


def bars(title, desc, targets, x, w=8, h=8, unit="none", decimals=0, colors=None):
    overrides = [
        {
            "matcher": {"id": "byName", "options": name},
            "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}],
        }
        for name, c in (colors or {}).items()
    ]
    return panel(
        "bargauge",
        title,
        desc,
        targets,
        x,
        w,
        h,
        fieldConfig={
            "defaults": {"unit": unit, "decimals": decimals, "min": 0, "color": {"mode": "palette-classic"}},
            "overrides": overrides,
        },
        options={
            "orientation": "horizontal",
            "displayMode": "gradient",
            "showUnfilled": True,
            "valueMode": "color",
            "namePlacement": "left",
            "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
        },
    )


def advance(h: int) -> None:
    global _y
    _y += h


GREEN_RED = [{"color": "red", "value": None}, {"color": "green", "value": 1}]
ZERO_GOOD = [{"color": "green", "value": None}, {"color": "red", "value": 1}]
SEV = {"critical": "dark-red", "major": "orange", "minor": "yellow", "info": "blue"}
CAT = {"vulnerability": "red", "bug": "orange", "error": "purple", "code_smell": "yellow"}
CONTAINER = 'container_label_com_docker_compose_service!=""'


# seconds since each compose service was last seen; max_over_time keeps a stopped container's last
# sample for 1 h, so it shows DOWN instead of vanishing (same expression as the ContainerDown alert)
SERVICE_SEEN = (
    'time() - max by (service) (label_replace(max_over_time(container_last_seen{container_label_com_docker_compose_service!~"|elk-setup|kibana-setup"}[1h]), '
    '"service", "$1", "container_label_com_docker_compose_service", "(.+)"))'
)


def by_service(expr: str) -> str:
    return f'sum by (service) (label_replace({expr}, "service", "$1", "container_label_com_docker_compose_service", "(.+)"))'


# ---------------------------------------------------------------- 1. Platform Health
row("Platform Health", "Is everything running, and does the machine have enough CPU, memory and disk?")
stat(
    "Orchestrator",
    "Prometheus can read the orchestrator's /metrics (1 = UP).",
    'max(up{job="codeguardian-orchestrator"}) or vector(0)',
    0,
    thresholds=GREEN_RED,
    mappings=[{"type": "value", "options": {"0": {"text": "DOWN"}, "1": {"text": "UP"}}}],
)
stat(
    "Monitoring targets up",
    "How many of the scraped services answer (orchestrator, node-exporter, cAdvisor, "
    "Alertmanager, Prometheus). Status > Targets in Prometheus shows the details.",
    "sum(up)",
    4,
    color="green",
)
stat(
    "Containers running",
    "CodeGuardian containers seen by cAdvisor in the last minute.",
    f"count(time() - container_last_seen{{{CONTAINER}}} < 60) or vector(0)",
    8,
    color="green",
)
gauge(
    "Machine CPU",
    "CPU in use on the Docker host / VM (node-exporter). Alert above 85 % for 5 min.",
    '100 * (1 - avg(rate(node_cpu_seconds_total{mode="idle"}[$__rate_interval])))',
    12,
)
gauge(
    "Machine memory",
    "Memory in use on the Docker host / VM. Alert when less than 10 % is free.",
    "100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)",
    16,
)
gauge(
    "Disk used",
    "Fullest data disk of the host (ext4/xfs, over 10 GB). Alert when less than 10 % is free.",
    'max(100 * (1 - node_filesystem_avail_bytes{fstype=~"ext4|xfs"} / node_filesystem_size_bytes{fstype=~"ext4|xfs"}) and node_filesystem_size_bytes{fstype=~"ext4|xfs"} > 10e9)',
    20,
)
advance(5)
panel(
    "stat",
    "Service status (UP / DOWN per container)",
    "One tile per CodeGuardian container: UP = seen by cAdvisor in the last minute, DOWN = stopped or crashed "
    "(remembered for 1 h after it was last seen). The same rule (ContainerDown) sends a Slack alert.",
    [prom(f"{SERVICE_SEEN} < bool 60", "{{service}}", instant=True)],
    0,
    24,
    4,
    options={
        "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
        "textMode": "value_and_name",
        "colorMode": "background",
        "graphMode": "none",
        "justifyMode": "center",
        "orientation": "auto",
        "wideLayout": True,
    },
    fieldConfig={
        "defaults": {
            "thresholds": {"mode": "absolute", "steps": GREEN_RED},
            "mappings": [{"type": "value", "options": {"0": {"text": "DOWN"}, "1": {"text": "UP"}}}],
            "unit": "none",
        },
        "overrides": [],
    },
)
advance(4)
series(
    "CPU per container",
    "CPU used by each CodeGuardian container (cAdvisor; 100 % = one full core).",
    [
        prom(
            by_service(f"rate(container_cpu_usage_seconds_total{{{CONTAINER}}}[$__rate_interval])")
            + " * 100",
            "{{service}}",
        )
    ],
    0,
    unit="percent",
)
series(
    "Memory per container",
    "Memory used by each CodeGuardian container (working set, cAdvisor).",
    [prom(by_service(f"container_memory_working_set_bytes{{{CONTAINER}}}"), "{{service}}")],
    12,
    unit="bytes",
)
advance(8)
panel(
    "table",
    "Active alerts (Prometheus -> Alertmanager -> Slack)",
    "Alerts firing right now (rules in monitoring/alerts.yml). Each one is sent to your Slack channel (and is "
    "logged to Kibana as kind=alert). Empty table = nothing is wrong.",
    [prom('ALERTS{alertstate="firing"}', instant=True) | {"format": "table"}],
    0,
    24,
    5,
    transformations=[
        {
            "id": "organize",
            "options": {
                "excludeByName": {
                    "Time": True,
                    "Value": True,
                    "__name__": True,
                    "alertstate": True,
                    "instance": True,
                    "job": True,
                },
                "renameByName": {"alertname": "alert", "severity": "severity", "service": "container"},
            },
        }
    ],
    fieldConfig={
        "defaults": {},
        "overrides": [
            {
                "matcher": {"id": "byName", "options": "severity"},
                "properties": [
                    {"id": "custom.cellOptions", "value": {"type": "color-background"}},
                    {
                        "id": "mappings",
                        "value": [
                            {
                                "type": "value",
                                "options": {
                                    "critical": {"color": "red"},
                                    "warning": {"color": "orange"},
                                    "info": {"color": "blue"},
                                },
                            }
                        ],
                    },
                ],
            }
        ],
    },
    options={"showHeader": True},
)
advance(5)

# ---------------------------------------------------------------- 2. Agent Performance
row("Agent Performance", "How long each agent and each pipeline step takes, and whether calls succeed.")
stat(
    "Agent calls",
    "A2A calls from the orchestrator to the agents (scanner, validator, report, report validator, "
    "PR gate) in the selected time range.",
    total("codeguardian_agent_call_duration_seconds_count"),
    0,
)
stat(
    "Failed agent calls",
    "Agent calls that failed after one retry (the scan then fails closed = BLOCK).",
    total('codeguardian_agent_call_duration_seconds_count{ok="false"}'),
    4,
    thresholds=ZERO_GOOD,
)
stat(
    "Average scan time",
    "Average wall time of a finished scan in the selected time range.",
    f"sum(increase(codeguardian_scan_duration_seconds_sum{RANGE})) / sum(increase(codeguardian_scan_duration_seconds_count{RANGE}))",
    8,
    unit="s",
    decimals=1,
)
stat(
    "Slowest scans (95 %)",
    "95 % of scans in the selected time range finished faster than this.",
    f"histogram_quantile(0.95, sum by (le) (increase(codeguardian_scan_duration_seconds_bucket{RANGE})))",
    12,
    unit="s",
    decimals=1,
)
stat(
    "Average agent call",
    "Average time of one agent call (all agents).",
    f"sum(increase(codeguardian_agent_call_duration_seconds_sum{RANGE})) / sum(increase(codeguardian_agent_call_duration_seconds_count{RANGE}))",
    16,
    unit="s",
    decimals=2,
)
stat(
    "Pipeline steps run",
    "LangGraph steps executed (prepare repo, scan, validate, report, ...).",
    total("codeguardian_node_duration_seconds_count"),
    20,
)
advance(4)
bars(
    "Average time per agent",
    "Average A2A call time per agent in the selected time range.",
    [
        prom(
            f"sum by (agent) (increase(codeguardian_agent_call_duration_seconds_sum{RANGE})) / "
            f"sum by (agent) (increase(codeguardian_agent_call_duration_seconds_count{RANGE}))",
            "{{agent}}",
            instant=True,
        )
    ],
    0,
    unit="s",
    decimals=2,
)
bars(
    "Calls per agent",
    "How often each agent was called in the selected time range.",
    [
        prom(
            f"round(sum by (agent) (increase(codeguardian_agent_call_duration_seconds_count{RANGE})))",
            "{{agent}}",
            instant=True,
        )
    ],
    8,
)
bars(
    "Average time per pipeline step",
    "Where a scan spends its time: average duration of each LangGraph step.",
    [
        prom(
            f"sum by (node) (increase(codeguardian_node_duration_seconds_sum{RANGE})) / "
            f"sum by (node) (increase(codeguardian_node_duration_seconds_count{RANGE}))",
            "{{node}}",
            instant=True,
        )
    ],
    16,
    unit="s",
    decimals=2,
)
advance(8)
series(
    "Scan duration",
    "Average and 95th percentile scan time (15-minute window).",
    [
        prom(
            "sum(rate(codeguardian_scan_duration_seconds_sum[15m])) / sum(rate(codeguardian_scan_duration_seconds_count[15m]))",
            "average",
        ),
        prom(
            "histogram_quantile(0.95, sum by (le) (rate(codeguardian_scan_duration_seconds_bucket[15m])))",
            "95 % faster than",
            ref="B",
        ),
    ],
    0,
    unit="s",
)
series(
    "Agent call time over time",
    "Average call time per agent (15-minute window).",
    [
        prom(
            "sum by (agent) (rate(codeguardian_agent_call_duration_seconds_sum[15m])) / "
            "sum by (agent) (rate(codeguardian_agent_call_duration_seconds_count[15m]))",
            "{{agent}}",
        )
    ],
    12,
    unit="s",
)
advance(8)

# ---------------------------------------------------------------- 3. LLM Usage and Cost
row(
    "LLM Usage and Cost",
    "Azure OpenAI tokens and an estimated cost. Local Docker runs with USE_LLM=false "
    "(no Azure credentials in the containers), so these stay 0 there; the deployed system fills them.",
)
TOK_IN = total('codeguardian_llm_tokens_token_total{kind="input"}')
TOK_OUT = total('codeguardian_llm_tokens_token_total{kind="output"}')
COST = (
    f'(sum(increase(codeguardian_llm_tokens_token_total{{kind="input"}}{RANGE})) or vector(0)) / 1e6 * $price_in'
    f' + (sum(increase(codeguardian_llm_tokens_token_total{{kind="output"}}{RANGE})) or vector(0)) / 1e6 * $price_out'
)
SCANS = f"sum(increase(codeguardian_scans_total{RANGE}))"
stat(
    "Tokens in (prompt)",
    "Prompt tokens sent to the model in the selected time range.",
    TOK_IN,
    0,
    color="purple",
)
stat(
    "Tokens out (answer)",
    "Tokens the model generated in the selected time range.",
    TOK_OUT,
    4,
    color="purple",
)
stat(
    "AI tool calls",
    "Tools the scanner agent called (read file, search knowledge base, ...).",
    total("codeguardian_tool_calls_total"),
    8,
    color="purple",
)
stat(
    "Estimated cost",
    "Tokens x price per 1 M tokens (variables price_in / price_out at the top; default "
    "gpt-4.1-mini list price). An estimate, not the Azure bill.",
    COST,
    12,
    unit="currencyUSD",
    decimals=4,
    color="orange",
)
stat(
    "Cost per scan",
    "Estimated cost divided by finished scans.",
    f"({COST}) / {SCANS}",
    16,
    unit="currencyUSD",
    decimals=4,
    color="orange",
)
stat(
    "Tokens per scan",
    "Average tokens (in + out) per finished scan.",
    f"sum(increase(codeguardian_llm_tokens_token_total{RANGE})) / {SCANS}",
    20,
    color="purple",
)
advance(4)
series(
    "Tokens over time (per 5 min)",
    "Prompt and answer tokens per 5 minutes.",
    [prom("sum by (kind) (increase(codeguardian_llm_tokens_token_total[5m]))", "{{kind}}")],
    0,
    stack=True,
)
series(
    "Estimated cost over time (per hour)",
    "Estimated USD per hour from the token counters.",
    [
        prom(
            'sum(increase(codeguardian_llm_tokens_token_total{kind="input"}[1h])) / 1e6 * $price_in + '
            'sum(increase(codeguardian_llm_tokens_token_total{kind="output"}[1h])) / 1e6 * $price_out',
            "USD / hour",
        )
    ],
    12,
    unit="currencyUSD",
)
advance(8)

# ---------------------------------------------------------------- 4. PR Gate and Quality
row("PR Gate and Quality", "What the gate decided (rule-based, in code) and what the scans found.")
stat(
    "Scans finished",
    "Finished scans in the selected time range (top right).",
    total("codeguardian_scans_total"),
    0,
)
stat(
    "Blocked",
    "Gate decision BLOCK: a validated critical/major vulnerability, bug or error, or a failed scan.",
    total('codeguardian_gate_decisions_total{decision="block"}'),
    4,
    color="red",
)
stat(
    "Approved with warnings",
    "Only minor findings / code smells.",
    total('codeguardian_gate_decisions_total{decision="approve_with_warnings"}'),
    8,
    color="orange",
)
stat(
    "Approved",
    "No findings that matter.",
    total('codeguardian_gate_decisions_total{decision="approve"}'),
    12,
    color="green",
)
stat(
    "Block rate",
    "Blocked / all gate decisions in the selected time range.",
    f'100 * sum(increase(codeguardian_gate_decisions_total{{decision="block"}}{RANGE})) / '
    f"sum(increase(codeguardian_gate_decisions_total{RANGE}))",
    16,
    unit="percent",
    color="red",
)
stat(
    "Reviewer overrides",
    "Blocked PRs a reviewer approved anyway (reason + user stored).",
    total('codeguardian_scans_total{status="overridden"}'),
    20,
    color="purple",
)
advance(4)
panel(
    "piechart",
    "Gate decisions",
    "Share of BLOCK / APPROVE WITH WARNINGS / APPROVE.",
    [
        prom(
            f"round(sum by (decision) (increase(codeguardian_gate_decisions_total{RANGE})))",
            "{{decision}}",
            instant=True,
        )
    ],
    0,
    8,
    8,
    fieldConfig={
        "defaults": {},
        "overrides": [
            {
                "matcher": {"id": "byName", "options": n},
                "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}],
            }
            for n, c in {"block": "red", "approve_with_warnings": "orange", "approve": "green"}.items()
        ],
    },
    options={
        "pieType": "donut",
        "legend": {"displayMode": "table", "placement": "right", "values": ["value"]},
        "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
    },
)
bars(
    "Findings by severity",
    "Validated findings in the selected time range.",
    [
        prom(total(f'codeguardian_findings_total{{severity="{s}"}}'), s, instant=True, ref=chr(65 + i))
        for i, s in enumerate(SEV)
    ],
    8,
    colors=SEV,
)
bars(
    "Findings by type",
    "Validated findings by category.",
    [
        prom(total(f'codeguardian_findings_total{{category="{c}"}}'), c, instant=True, ref=chr(65 + i))
        for i, c in enumerate(CAT)
    ],
    16,
    colors=CAT,
)
advance(8)
series(
    "Scans over time (per 5 min, by result)",
    "approved/failed = full scans; passed/blocked/overridden = PRs.",
    [prom("sum by (status) (increase(codeguardian_scans_total[5m]))", "{{status}}")],
    0,
    stack=True,
)
stat(
    "False alarms removed",
    "Findings the validator agent rejected as not real (precision).",
    total("codeguardian_validator_rejected_total"),
    12,
    w=6,
    color="green",
)
stat(
    "Report builds per scan",
    "1 = the first report passed the report validator; more = rebuilt (max 3).",
    f"sum(increase(codeguardian_report_attempts_sum{RANGE})) / sum(increase(codeguardian_report_attempts_count{RANGE}))",
    18,
    w=6,
    decimals=2,
)
advance(4)
stat(
    "Validated findings",
    "All validated findings in the selected time range.",
    total("codeguardian_findings_total"),
    12,
    w=6,
    color="orange",
)
stat(
    "Agent calls per scan",
    "A2A hops per scan.",
    f"sum(increase(codeguardian_a2a_calls_total{RANGE})) / {SCANS}",
    18,
    w=6,
    decimals=1,
)
advance(4)

# ---------------------------------------------------------------- 5. Errors and Logs
row(
    "Errors and Logs",
    "Failures (metrics) and the application logs (Elasticsearch / ELK). Log panels need the "
    "ELK stack running; Kibana Discover shows the same logs.",
)
stat(
    "Scans failed (fail closed)",
    "Scans that crashed, timed out or failed report validation - they BLOCK.",
    total('codeguardian_scans_total{status="failed"}'),
    0,
    thresholds=ZERO_GOOD,
)
stat(
    "Failed pipeline steps",
    "LangGraph steps that ended in an error.",
    total('codeguardian_node_duration_seconds_count{outcome="failed"}'),
    4,
    thresholds=ZERO_GOOD,
)
stat(
    "Failed agent calls",
    "Agent calls that failed after one retry.",
    total('codeguardian_agent_call_duration_seconds_count{ok="false"}'),
    8,
    thresholds=ZERO_GOOD,
)
stat(
    "Alerts firing",
    "Alerts firing now (table in Platform Health; sent to Slack).",
    'count(ALERTS{alertstate="firing"}) or vector(0)',
    12,
    thresholds=ZERO_GOOD,
)
panel(
    "stat",
    "Error log lines",
    "Log lines with level ERROR in the selected time range (Elasticsearch).",
    [
        {
            "refId": "A",
            "datasource": ES,
            "query": "level:ERROR",
            "metrics": [{"type": "count", "id": "1"}],
            "bucketAggs": [
                {"type": "date_histogram", "field": "@timestamp", "id": "2", "settings": {"interval": "auto"}}
            ],
            "timeField": "@timestamp",
        }
    ],
    16,
    4,
    4,
    fieldConfig={
        "defaults": {"thresholds": {"mode": "absolute", "steps": ZERO_GOOD}, "color": {"mode": "thresholds"}},
        "overrides": [],
    },
    options={
        "reduceOptions": {"calcs": ["sum"], "fields": "", "values": False},
        "colorMode": "background",
        "graphMode": "none",
        "textMode": "value",
    },
)
panel(
    "stat",
    "Log lines",
    "All CodeGuardian log lines in the selected time range (Elasticsearch).",
    [
        {
            "refId": "A",
            "datasource": ES,
            "query": "*",
            "metrics": [{"type": "count", "id": "1"}],
            "bucketAggs": [
                {"type": "date_histogram", "field": "@timestamp", "id": "2", "settings": {"interval": "auto"}}
            ],
            "timeField": "@timestamp",
        }
    ],
    20,
    4,
    4,
    fieldConfig={"defaults": {"color": {"mode": "fixed", "fixedColor": "blue"}}, "overrides": []},
    options={
        "reduceOptions": {"calcs": ["sum"], "fields": "", "values": False},
        "colorMode": "background",
        "graphMode": "none",
        "textMode": "value",
    },
)
advance(4)
panel(
    "timeseries",
    "Log lines by level",
    "Log volume per level (Elasticsearch).",
    [
        {
            "refId": "A",
            "datasource": ES,
            "query": "*",
            "metrics": [{"type": "count", "id": "1"}],
            "bucketAggs": [
                {
                    "type": "terms",
                    "field": "level",
                    "id": "2",
                    "settings": {"size": "10", "order": "desc", "orderBy": "_count", "min_doc_count": "1"},
                },
                {
                    "type": "date_histogram",
                    "field": "@timestamp",
                    "id": "3",
                    "settings": {"interval": "auto"},
                },
            ],
            "timeField": "@timestamp",
        }
    ],
    0,
    12,
    8,
    fieldConfig={
        "defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 60, "stacking": {"mode": "normal"}}},
        "overrides": [
            {
                "matcher": {"id": "byName", "options": n},
                "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}],
            }
            for n, c in {"ERROR": "red", "WARNING": "orange", "INFO": "green"}.items()
        ],
    },
)
panel(
    "bargauge",
    "Log lines per service",
    "Which container wrote how many log lines (Elasticsearch).",
    [
        {
            "refId": "A",
            "datasource": ES,
            "query": "*",
            "metrics": [{"type": "count", "id": "1"}],
            "bucketAggs": [
                {
                    "type": "terms",
                    "field": "service",
                    "id": "2",
                    "settings": {"size": "15", "order": "desc", "orderBy": "_count", "min_doc_count": "1"},
                }
            ],
            "timeField": "@timestamp",
        }
    ],
    12,
    12,
    8,
    options={
        "orientation": "horizontal",
        "displayMode": "gradient",
        "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": True},
    },
)
advance(8)
panel(
    "logs",
    "Latest errors and warnings",
    "Newest ERROR / WARNING log lines (all services). Click a line for its "
    "fields (service, scan_id, logger). Full search: Kibana Discover or the 'logs (ELK)' dashboard.",
    [
        {
            "refId": "A",
            "datasource": ES,
            "query": "level:(ERROR OR WARNING)",
            "metrics": [{"type": "logs", "id": "1", "settings": {"limit": "200"}}],
            "bucketAggs": [],
            "timeField": "@timestamp",
        }
    ],
    0,
    24,
    10,
    options={"showTime": True, "wrapLogMessage": True, "sortOrder": "Descending", "enableLogDetails": True},
)
advance(10)

dashboard = {
    "uid": "codeguardian",
    "title": "CodeGuardian AI - monitoring",
    "description": "Custom CodeGuardian AI dashboard: Platform Health, Agent Performance, LLM Usage and Cost, "
    "PR Gate and Quality, Errors and Logs. Generated by monitoring/grafana/build_dashboard.py.",
    "tags": ["codeguardian"],
    "timezone": "browser",
    "editable": True,
    "graphTooltip": 1,
    "refresh": "30s",
    "time": {"from": "now-6h", "to": "now"},
    "schemaVersion": 41,
    "version": 1,
    "links": [
        {"title": "Logs (ELK)", "type": "link", "url": "/d/codeguardian-logs", "icon": "doc"},
        {
            "title": "Machine (Node Exporter Full)",
            "type": "link",
            "url": "/d/node-exporter-full",
            "icon": "dashboard",
        },
        {
            "title": "Containers (cAdvisor)",
            "type": "link",
            "url": "/d/cadvisor-exporter",
            "icon": "dashboard",
        },
        {
            "title": "Alerts (Grafana)",
            "type": "link",
            "url": "/alerting/groups?groupBy=alertname",
            "icon": "bolt",
        },
    ],
    "templating": {
        "list": [
            {
                "name": "price_in",
                "label": "USD per 1M input tokens",
                "type": "textbox",
                "query": "0.40",
                "current": {"text": "0.40", "value": "0.40"},
                "hide": 0,
            },
            {
                "name": "price_out",
                "label": "USD per 1M output tokens",
                "type": "textbox",
                "query": "1.60",
                "current": {"text": "1.60", "value": "1.60"},
                "hide": 0,
            },
        ]
    },
    "panels": panels,
}

OUT.write_text(json.dumps(dashboard, indent=2) + "\n", encoding="utf-8")
print(f"wrote {OUT} ({len(panels)} panels)")

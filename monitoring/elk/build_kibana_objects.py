# ruff: noqa: E501
"""Generate monitoring/elk/kibana_objects.ndjson: Kibana saved searches, charts and dashboards.

    .\\.venv\\Scripts\\python.exe monitoring\\elk\\build_kibana_objects.py

`setup.sh kibana` (service kibana-setup, run by monitoring\\start.ps1) imports the file with overwrite.
Log lines carry `kind`: span (one per trace span, TRACES_TO_LOGS), scan (one per finished scan with its
numbers), alert (Alertmanager -> Logstash webhook), or nothing (a normal log line). Kibana then shows:
  Discover -> Open:   CodeGuardian - errors and warnings / scans / traces / alerts / all logs
  Dashboards:         CodeGuardian - logs overview
                      CodeGuardian - scans, traces and alerts
                      CodeGuardian AI - monitoring (Kibana)  (the Grafana dashboard; build_kibana_monitoring.py)
All objects use the data view "codeguardian-logs" (index codeguardian-logs-*).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import build_kibana_monitoring as monitoring  # noqa: E402  (the Grafana dashboard, rebuilt for Kibana)

OUT = Path(__file__).with_name("kibana_objects.ndjson")
DV = "codeguardian-logs"
COLUMNS = ["service", "level", "message", "scan_id", "trace_id"]


def search(oid: str, title: str, query: str, description: str, columns: list[str] | None = None) -> dict:
    source = {
        "query": {"query": query, "language": "kuery"},
        "filter": [],
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    }
    view = {
        "columns": columns or COLUMNS,
        "sort": [["@timestamp", "desc"]],
        "grid": {},
        "hideChart": False,
        "isTextBasedQuery": False,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(source)},
    }
    return {
        "type": "search",
        "id": oid,
        # Kibana 9.5 keeps a saved search's view only in "tabs" (Discover tabs; one tab here).
        "attributes": {
            "title": title,
            "description": description,
            "tabs": [{"id": f"{oid}-tab", "label": title, "attributes": view}],
        },
        "references": [
            {"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": DV}
        ],
    }


def lens(
    oid: str, title: str, vis_type: str, columns: dict, order: list[str], visualization: dict, query: str = ""
) -> dict:
    return {
        "type": "lens",
        "id": oid,
        "attributes": {
            "title": title,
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
        "references": [{"type": "index-pattern", "id": DV, "name": "indexpattern-datasource-layer-l1"}],
    }


COUNT = {
    "label": "Log lines",
    "dataType": "number",
    "operationType": "count",
    "sourceField": "___records___",
    "isBucketed": False,
    "scale": "ratio",
}


def terms(field: str, size: int, order_by: str = "count") -> dict:
    return {
        "label": field,
        "dataType": "string",
        "operationType": "terms",
        "sourceField": field,
        "isBucketed": True,
        "scale": "ordinal",
        "params": {
            "size": size,
            "orderBy": {"type": "column", "columnId": order_by},
            "orderDirection": "desc",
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


def metric(op: str, field: str, label: str) -> dict:
    return {
        "label": label,
        "customLabel": True,
        "dataType": "number",
        "operationType": op,
        "sourceField": field,
        "isBucketed": False,
        "scale": "ratio",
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
        "layers": [layer],
    }


NOT_SPANS = 'not kind : "span"'  # log charts count log lines, not trace steps

by_level = lens(
    "cg-lens-level-over-time",
    "Log lines by level over time",
    "lnsXY",
    {
        "time": {
            "label": "@timestamp",
            "dataType": "date",
            "operationType": "date_histogram",
            "sourceField": "@timestamp",
            "isBucketed": True,
            "scale": "interval",
            "params": {"interval": "auto"},
        },
        "count": COUNT,
        "level": terms("level", 5),
    },
    ["level", "time", "count"],
    {
        "preferredSeriesType": "bar_stacked",
        "legend": {"isVisible": True, "position": "right"},
        "layers": [
            {
                "layerId": "l1",
                "layerType": "data",
                "seriesType": "bar_stacked",
                "xAccessor": "time",
                "accessors": ["count"],
                "splitAccessor": "level",
            }
        ],
    },
    NOT_SPANS,
)

by_service = lens(
    "cg-lens-lines-per-service",
    "Log lines per service",
    "lnsPie",
    {"service": terms("service", 12), "count": COUNT},
    ["service", "count"],
    {
        "shape": "donut",
        "layers": [
            {
                "layerId": "l1",
                "layerType": "data",
                "primaryGroups": ["service"],
                "metrics": ["count"],
                "numberDisplay": "value",
                "categoryDisplay": "default",
                "legendDisplay": "default",
            }
        ],
    },
    NOT_SPANS,
)

SCANS_Q = 'kind : "scan"'
scans_by_decision = lens(
    "cg-lens-scans-by-decision",
    "Scans by gate decision",
    "lnsXY",
    {
        "time": DATE,
        "count": {**COUNT, "label": "Scans", "customLabel": True},
        "decision": terms("decision", 5),
    },
    ["decision", "time", "count"],
    xy("bar_stacked", "time", ["count"], "decision"),
    SCANS_Q,
)
scan_duration = lens(
    "cg-lens-scan-duration",
    "Average scan time (s)",
    "lnsXY",
    {"time": DATE, "avg": metric("average", "duration_s", "Average scan time (s)")},
    ["time", "avg"],
    xy("line", "time", ["avg"]),
    SCANS_Q,
)
tokens = lens(
    "cg-lens-tokens",
    "LLM tokens per period",
    "lnsXY",
    {
        "time": DATE,
        "tin": metric("sum", "tokens_input", "Tokens in (prompt)"),
        "tout": metric("sum", "tokens_output", "Tokens out (answer)"),
    },
    ["time", "tin", "tout"],
    xy("bar_stacked", "time", ["tin", "tout"]),
    SCANS_Q,
)
findings = lens(
    "cg-lens-findings",
    "Findings by severity per period",
    "lnsXY",
    {
        "time": DATE,
        "crit": metric("sum", "findings_critical", "critical"),
        "maj": metric("sum", "findings_major", "major"),
        "min": metric("sum", "findings_minor", "minor"),
        "inf": metric("sum", "findings_info", "info"),
    },
    ["time", "crit", "maj", "min", "inf"],
    xy("bar_stacked", "time", ["crit", "maj", "min", "inf"]),
    SCANS_Q,
)
slow_spans = lens(
    "cg-lens-slow-spans",
    "Slowest steps in traces (average ms per span name)",
    "lnsXY",
    {"name": terms("span_name", 15, "avg"), "avg": metric("average", "duration_ms", "Average ms")},
    ["name", "avg"],
    xy("bar_horizontal", "name", ["avg"]),
    'kind : "span"',
)
alerts_by_service = lens(
    "cg-lens-alerts",
    "Alerts fired, by container / service",
    "lnsXY",
    {
        "time": DATE,
        "count": {**COUNT, "label": "Alerts", "customLabel": True},
        "service": terms("service", 10),
    },
    ["service", "time", "count"],
    xy("bar_stacked", "time", ["count"], "service"),
    'kind : "alert" and alert_status : "firing"',
)

searches = [
    search(
        "cg-search-errors",
        "CodeGuardian - errors and warnings",
        'level : "ERROR" or level : "WARNING"',
        "Every ERROR / WARNING line (failed scans, tracebacks, firing alerts), newest first. Click a scan_id to see that scan.",
    ),
    search(
        "cg-search-scan-results",
        "CodeGuardian - scans",
        SCANS_Q,
        "One line per finished scan with its numbers: scan_id, status, decision, time, findings, tokens.",
        [
            "scan_id",
            "status",
            "decision",
            "duration_s",
            "findings_total",
            "findings_critical",
            "findings_major",
            "tokens_input",
            "tokens_output",
            "trace_id",
        ],
    ),
    search(
        "cg-search-traces",
        "CodeGuardian - traces",
        'kind : "span"',
        'One line per trace span. Filter trace_id : "<id>" to see every step of one scan across all agents.',
        ["trace_id", "service", "span_name", "duration_ms", "span_status", "scan_id", "parent_span_id"],
    ),
    search(
        "cg-search-alerts",
        "CodeGuardian - alerts",
        'kind : "alert"',
        "Every alert Alertmanager sent to Slack: firing (ERROR) and resolved (INFO).",
        ["alert_status", "alert_name", "service", "severity", "message"],
    ),
    search(
        "cg-search-all",
        "CodeGuardian - all logs",
        'not kind : "span"',
        "All log lines of the CodeGuardian services (trace steps are in CodeGuardian - traces).",
    ),
]


def dashboard(oid: str, title: str, description: str, panels: list[tuple]) -> dict:
    """panels: (object, x, y, w, h) on Kibana's 48-column grid."""
    return {
        "type": "dashboard",
        "id": oid,
        "attributes": {
            "title": title,
            "description": description,
            "timeRestore": True,
            "timeFrom": "now-24h",
            "timeTo": "now",
            "refreshInterval": {"pause": False, "value": 30000},
            "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
            "panelsJSON": json.dumps(
                [
                    {
                        "type": o["type"],
                        "gridData": {"x": x, "y": y, "w": w, "h": h, "i": f"p{i}"},
                        "panelIndex": f"p{i}",
                        "embeddableConfig": {},
                        "panelRefName": f"panel_p{i}",
                    }
                    for i, (o, x, y, w, h) in enumerate(panels)
                ]
            ),
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})
            },
        },
        "references": [
            {"name": f"p{i}:panel_p{i}", "type": o["type"], "id": o["id"]}
            for i, (o, *_rest) in enumerate(panels)
        ],
    }


S = {o["id"]: o for o in searches}
dashboards = [
    dashboard(
        "cg-dashboard-logs",
        "CodeGuardian - logs overview",
        "Everything on one page: scans (with scan_id), log lines by level and service, errors and warnings, "
        "alerts, the latest log lines and trace steps. Time picker: last 24 h; widen it if a panel is empty.",
        [
            (scans_by_decision, 0, 0, 16, 12),
            (by_level, 16, 0, 20, 12),
            (by_service, 36, 0, 12, 12),
            (S["cg-search-scan-results"], 0, 12, 48, 12),
            (S["cg-search-errors"], 0, 24, 48, 12),
            (S["cg-search-alerts"], 0, 36, 48, 10),
            (S["cg-search-all"], 0, 46, 48, 14),
            (S["cg-search-traces"], 0, 60, 48, 12),
        ],
    ),
    dashboard(
        "cg-dashboard-scans",
        "CodeGuardian - scans, traces and alerts",
        "Scans (decisions, time, findings, tokens), trace spans and alerts, all from the log index.",
        [
            (scans_by_decision, 0, 0, 24, 12),
            (findings, 24, 0, 24, 12),
            (scan_duration, 0, 12, 16, 12),
            (tokens, 16, 12, 16, 12),
            (alerts_by_service, 32, 12, 16, 12),
            (S["cg-search-scan-results"], 0, 24, 48, 14),
            (slow_spans, 0, 38, 20, 16),
            (S["cg-search-traces"], 20, 38, 28, 16),
            (S["cg-search-alerts"], 0, 54, 48, 12),
        ],
    ),
]

objects = [
    *searches,
    by_level,
    by_service,
    scans_by_decision,
    scan_duration,
    tokens,
    findings,
    slow_spans,
    alerts_by_service,
    *dashboards,
]
by_id = {o["id"]: o for o in objects}
mon_objects, mon_dashboard = monitoring.objects(by_id)
objects += [*mon_objects, mon_dashboard]
monitoring.METRICBEAT_YML.write_text(monitoring.metricbeat_yml(), encoding="utf-8", newline="\n")
monitoring.FIELDS_JSON.write_text(monitoring.fields_json(), encoding="utf-8", newline="\n")
# Object versions of Kibana 9.5 (read from objects Kibana created itself): without them the import runs
# every upgrade step since 7.x on these already-current objects and fails.
VERSIONS = {"search": "10.13.0", "lens": "10.1.0", "dashboard": "10.3.0", "visualization": "8.5.0"}
for o in objects:
    o["coreMigrationVersion"] = "8.8.0"
    o["typeMigrationVersion"] = VERSIONS[o["type"]]
OUT.write_text(
    "".join(json.dumps(o, separators=(",", ":")) + "\n" for o in objects), encoding="utf-8", newline="\n"
)
print(
    f"wrote {OUT} ({len(objects)} objects) and {monitoring.METRICBEAT_YML.name} ({len(monitoring.QUERIES)} queries)"
)

"""Prometheus + Grafana monitoring: /metrics is opt-in and exposes the scan metrics after a scan."""

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_metrics_endpoint_is_off_by_default(tmp_path):
    from tests.test_orchestrator import make_client

    with make_client(tmp_path) as c:
        assert c.get("/metrics").status_code == 404


@pytest.mark.skipif(
    __import__("os").environ.get("GITLEAKS_BIN") is None, reason="needs GITLEAKS_BIN (full scan)"
)
def test_metrics_endpoint_counts_a_finished_scan(tmp_path):
    from tests.test_orchestrator import make_client, start, wait

    with make_client(tmp_path, prometheus_metrics=True) as c:
        wait(c, start(c))
        text = c.get("/metrics/").text
    assert 'codeguardian_scans_total{mode="full"' in text
    assert "codeguardian_findings_total" in text and 'severity="critical"' in text
    assert "codeguardian_scan_duration_seconds_bucket" in text
    assert "seeded_repo" not in text and "/work" not in text  # counts only: no repo names or paths


def test_grafana_dashboard_queries_metrics_the_app_exports():
    dash = json.loads((ROOT / "monitoring/grafana/dashboards/codeguardian.json").read_text("utf-8"))
    rows = [p["title"] for p in dash["panels"] if p["type"] == "row"]
    assert rows == [
        "Platform Health",
        "Agent Performance",
        "LLM Usage and Cost",
        "PR Gate and Quality",
        "Errors and Logs",
    ]
    sources = {t["datasource"]["uid"] for p in dash["panels"] for t in p.get("targets", [])}
    assert sources == {"prometheus", "elasticsearch"}
    exprs = [t["expr"] for p in dash["panels"] for t in p.get("targets", []) if "expr" in t]
    for metric in (
        "codeguardian_agent_call_duration_seconds",
        "codeguardian_node_duration_seconds",
        "codeguardian_llm_tokens_token_total",
        "node_cpu_seconds_total",
        "ALERTS{",
    ):
        assert any(metric in e for e in exprs), metric
    prom = (ROOT / "monitoring/prometheus.yml").read_text("utf-8")
    assert "orchestrator:8000" in prom and "/metrics" in prom


def test_downloaded_template_gets_our_data_source_and_no_placeholders():
    from monitoring.grafana.add_template import prepare

    template = {
        "__inputs": [{"name": "DS_X", "type": "datasource", "pluginId": "prometheus"}],
        "__requires": [],
        "id": 7,
        "title": "T",
        "rows": [{"panels": [{"datasource": "${DS_X}", "targets": [{"expr": "up"}]}]}],
        "panels": [{"datasource": {"type": "prometheus", "uid": "${DS_X}"}}],
        "templating": {"list": [{"name": "job", "datasource": "${DS_X}"}]},
    }
    d = prepare(template, "t")
    text = json.dumps(d)
    assert "DS_X" not in text and "__inputs" not in d and "id" not in d and d["uid"] == "t"
    assert d["rows"][0]["panels"][0]["datasource"] == {"type": "prometheus", "uid": "prometheus"}


def test_shipped_template_dashboards_have_no_unfilled_placeholders():
    for f in (ROOT / "monitoring/grafana/dashboards").glob("*.json"):
        assert "${DS_" not in f.read_text("utf-8"), f.name


def test_counters_exist_at_zero_from_start_so_totals_survive_restarts():
    from prometheus_client import generate_latest

    from common import telemetry

    telemetry.setup("test", prometheus=True)
    text = generate_latest().decode()
    assert 'codeguardian_scans_total{mode="full"' in text and 'status="failed"' in text
    assert 'decision="approve_with_warnings"' in text and 'severity="info"' in text


def test_dashboard_totals_use_the_selected_time_range():
    dash = json.loads((ROOT / "monitoring/grafana/dashboards/codeguardian.json").read_text("utf-8"))
    totals = [
        t["expr"]
        for p in dash["panels"]
        if p["type"] == "stat"
        for t in p["targets"]
        if "increase(" in t.get("expr", "")
    ]
    assert len(totals) > 15 and all("[$__range]" in e for e in totals)


def test_elk_stack_is_least_privilege_and_only_reads_our_containers():
    import yaml

    compose = yaml.safe_load((ROOT / "docker-compose.elk.yml").read_text("utf-8"))["services"]
    assert compose["kibana"]["ports"] == ["127.0.0.1:5601:5601"]
    assert all("ports" not in compose[s] for s in ("elasticsearch", "logstash", "filebeat"))
    assert all(v.endswith(":ro") for v in compose["filebeat"]["volumes"] if not v.startswith("filebeat-data"))
    for svc in ("logstash", "kibana"):  # start only after the users exist
        assert compose[svc]["depends_on"]["elk-setup"]["condition"] == "service_completed_successfully"

    filebeat = yaml.safe_load((ROOT / "monitoring/elk/filebeat.yml").read_text("utf-8"))
    template = filebeat["filebeat.autodiscover"]["providers"][0]["templates"][0]
    assert template["condition"] == {"equals": {"docker.container.labels.codeguardian_logs": "true"}}

    pipeline = (ROOT / "monitoring/elk/logstash/pipeline/codeguardian.conf").read_text("utf-8")
    assert 'user => "cg_logstash"' in pipeline and "manage_template => false" in pipeline
    setup = (ROOT / "monitoring/elk/setup.sh").read_text("utf-8")
    assert '"privileges": ["read", "view_index_metadata"]' in setup  # grafana user is read-only
    assert "\r" not in setup  # bash on the VM


def test_app_containers_log_as_rotated_json_files_for_filebeat():
    import yaml

    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text("utf-8"))["services"]
    for name, svc in services.items():
        ours = str(svc.get("image", "")).startswith("codeguardian/")
        # Filebeat follows exactly our own app containers, by label (not image name: rebuilt images show an ID)
        assert (svc.get("labels") or {}).get("codeguardian_logs") == ("true" if ours else None), name
        if not ours:
            continue  # monitoring images
        assert svc["logging"]["driver"] == "json-file", name
        assert svc["logging"]["options"]["max-size"] == "20m", name


def test_vm_scripts_never_store_secrets_locally():
    deploy = (ROOT / "infra/vm/deploy.ps1").read_text("utf-8")
    assert "umask 077" in deploy and ".secrets.env" in deploy
    assert "Set-Content" not in deploy and "Out-File" not in deploy  # nothing written on this computer
    tunnel = (ROOT / "infra/vm/tunnel.ps1").read_text("utf-8")
    assert "-L 15601:127.0.0.1:5601" in tunnel


def test_metrics_alerts_and_traces_stack():
    import yaml

    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text("utf-8"))
    services = compose["services"]
    for name in ("node-exporter", "cadvisor", "alertmanager"):
        assert name in services, name
    # no page of their own: alerts are read in Slack, Grafana and Kibana
    for name in ("alertmanager", "node-exporter", "cadvisor"):
        assert "ports" not in services[name], name
    # the Slack webhook comes only from the environment (optional), never a value in a file
    alertmanager = services["alertmanager"]
    assert alertmanager["environment"]["SLACK_WEBHOOK_URL"] == "${SLACK_WEBHOOK_URL:-}"
    assert "unset SLACK_WEBHOOK_URL" in alertmanager["command"][0]
    assert alertmanager["read_only"] is True
    am = yaml.safe_load((ROOT / "monitoring/alertmanager.yml").read_text("utf-8"))
    receivers = {r["name"]: r for r in am["receivers"]}
    slack = receivers["slack"]["slack_configs"][0]
    # every alert also goes to Logstash (docker network only) so Kibana lists it, then on to Slack
    assert receivers["kibana"]["webhook_configs"][0]["url"] == "http://logstash:8080/"
    assert [r["receiver"] for r in am["route"]["routes"]] == ["kibana", "slack"]
    assert am["route"]["routes"][0]["continue"] is True
    assert slack["api_url_file"] == "/tmp/slack_webhook_url" and "api_url" not in slack
    assert "hooks.slack.com" not in (ROOT / "monitoring/alertmanager.yml").read_text("utf-8")

    prom = yaml.safe_load((ROOT / "monitoring/prometheus.yml").read_text("utf-8"))
    jobs = {j["job_name"]: j for j in prom["scrape_configs"]}
    assert {"codeguardian-orchestrator", "node", "cadvisor", "alertmanager"} <= set(jobs)
    keep = jobs["cadvisor"]["metric_relabel_configs"][0]
    assert keep["action"] == "keep" and keep["regex"] == "codeguardian"  # other projects not stored
    assert prom["alerting"]["alertmanagers"][0]["static_configs"][0]["targets"] == ["alertmanager:9093"]
    rules = yaml.safe_load((ROOT / "monitoring/alerts.yml").read_text("utf-8"))
    by_name = {r["alert"]: r for g in rules["groups"] for r in g["rules"]}
    assert {"OrchestratorDown", "HighCpu", "LowMemory", "ContainerDown"} <= set(by_name)
    # a stopped container's series ends; max_over_time keeps it visible so it is reported DOWN
    assert "max_over_time(container_last_seen" in by_name["ContainerDown"]["expr"]
    assert "$labels.service" in by_name["ContainerDown"]["annotations"]["summary"]
    elk = yaml.safe_load((ROOT / "docker-compose.elk.yml").read_text("utf-8"))["services"]
    assert "ports" not in elk["logstash"]  # the alert webhook port stays inside the docker network

    for f in ("node-exporter-full.json", "cadvisor-exporter.json"):
        text = (ROOT / "monitoring/grafana/dashboards" / f).read_text("utf-8")
        assert "${DS_" not in text, f


def test_log_lines_carry_the_trace_id_of_the_current_span():
    import io
    import json
    import logging

    from opentelemetry.sdk.trace import TracerProvider

    from common.logging import JsonFormatter

    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("trace-test")
    logger.addHandler(handler)
    logger.propagate = False
    tracer = TracerProvider().get_tracer("t")
    with tracer.start_as_current_span("scan") as span:
        logger.warning("inside")
    logger.warning("outside")
    inside, outside = (json.loads(line) for line in buf.getvalue().splitlines())
    assert inside["trace_id"] == format(span.get_span_context().trace_id, "032x")
    assert len(inside["span_id"]) == 16
    assert "trace_id" not in outside


def test_scan_outcome_is_logged_with_level_and_masked_errors(monkeypatch):
    """Failed scans reach Kibana / Grafana as ERROR lines; secrets in the error text are masked."""
    from services.orchestrator import app as orch

    calls = []
    for level in ("error", "warning", "info"):
        monkeypatch.setattr(orch.log, level, lambda msg, extra=None, _l=level: calls.append((_l, msg, extra)))
    secret = "ghp_" + "a" * 36  # gitleaks:allow
    orch._log_outcome({"status": "failed", "errors": [f"scan incomplete: token {secret}"]}, 3.2)
    orch._log_outcome({"status": "approved", "errors": ["scan incomplete: x.py: timeout"]}, 1.0)
    orch._log_outcome({"status": "approved", "decision": {"decision": "approve"}}, 1.0)
    assert [c[0] for c in calls] == ["error", "warning", "info"]
    assert secret not in calls[0][1] and secret not in str(calls[0][2])
    assert calls[2][2]["decision"] == "approve"


def test_kibana_objects_are_generated_and_imported():
    import json

    objs = [
        json.loads(line)
        for line in (ROOT / "monitoring/elk/kibana_objects.ndjson").read_text("utf-8").splitlines()
    ]
    titles = {o["attributes"]["title"] for o in objs}
    assert {
        "CodeGuardian - errors and warnings",
        "CodeGuardian - scans",
        "CodeGuardian - traces",
        "CodeGuardian - alerts",
        "CodeGuardian - logs overview",
        "CodeGuardian - scans, traces and alerts",
    } <= titles
    ids = {o["id"] for o in objs}
    for dash in (o for o in objs if o["type"] == "dashboard"):
        assert {r["id"] for r in dash["references"]} <= ids, dash["id"]  # every panel is in the file
    overview = next(o for o in objs if o["id"] == "cg-dashboard-logs")
    on_overview = {r["id"] for r in overview["references"]}
    # one page shows logs, errors, scans (scan_id), alerts and traces
    assert {
        "cg-search-scan-results",
        "cg-search-errors",
        "cg-search-alerts",
        "cg-search-all",
        "cg-search-traces",
    } <= on_overview
    assert all(o.get("typeMigrationVersion") for o in objs)  # else Kibana re-runs old upgrades and fails
    errors = next(o for o in objs if o["id"] == "cg-search-errors")
    assert (
        "ERROR" in errors["attributes"]["tabs"][0]["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"]
    )
    assert "kibana_objects.ndjson" in (ROOT / "monitoring/elk/setup.sh").read_text("utf-8")
    assert "\r" not in (ROOT / "monitoring/elk/kibana_objects.ndjson").read_text("utf-8")


def test_spans_become_log_lines_with_trace_ids(monkeypatch):
    """TRACES_TO_LOGS: each finished span -> one log line (kind=span) that Kibana groups by trace_id."""
    from opentelemetry.sdk.trace import TracerProvider

    from common import telemetry

    with TracerProvider().get_tracer("t").start_as_current_span("scan") as root:
        root.set_attribute("scan.id", "scan-1")
    rec = telemetry.span_record(root)
    assert rec["kind"] == "span" and rec["span_name"] == "scan" and rec["scan_id"] == "scan-1"
    assert rec["trace_id"] == format(root.get_span_context().trace_id, "032x")
    assert rec["parent_span_id"] is None and rec["duration_ms"] >= 0
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    monkeypatch.setenv("TRACES_TO_LOGS", "false")
    assert telemetry.tracing_enabled() is False
    monkeypatch.setenv("TRACES_TO_LOGS", "true")
    assert telemetry.tracing_enabled() is True


def test_scan_metrics_line_has_numbers_for_kibana(monkeypatch):
    from common import telemetry

    lines = []
    monkeypatch.setattr(telemetry.log, "info", lambda msg, extra=None: lines.append((msg, extra)))
    state = {
        "status": "approved",
        "decision": {"decision": "block"},
        "validated_findings": [
            {"severity": "critical", "category": "vulnerability"},
            {"severity": "critical", "category": "bug"},
            {"severity": "minor", "category": "code_smell"},
        ],
        "token_usage": [{"input": 10, "output": 5}],
    }
    telemetry.record_scan(state, 2.0)
    msg, extra = lines[-1]
    assert msg == "scan metrics" and extra["kind"] == "scan"
    assert extra["findings_total"] == 3 and extra["findings_critical"] == 2 and extra["findings_minor"] == 1
    assert extra["findings_major"] == 0 and extra["tokens_input"] == 10 and extra["decision"] == "block"


def test_logstash_turns_alerts_into_log_lines_and_compose_turns_traces_on():
    conf = (ROOT / "monitoring/elk/logstash/pipeline/codeguardian.conf").read_text("utf-8")
    assert "http { port => 8080" in conf and '"kind" => "alert"' in conf
    for field in ("span_name", "duration_ms", "findings_critical", "tokens_input"):
        assert f'"[app][{field}]" => "{field}"' in conf, field
    assert "TRACES_TO_LOGS: ${TRACES_TO_LOGS:-true}" in (ROOT / "docker-compose.yml").read_text("utf-8")
    dash = (ROOT / "monitoring/grafana/dashboards/codeguardian.json").read_text("utf-8")
    assert "Service status (UP / DOWN per container)" in dash and "127.0.0.1:9093" not in dash


def test_kibana_shows_the_grafana_monitoring_dashboard():
    """Metricbeat runs the same Prometheus queries; one list builds metricbeat.yml and the Kibana dashboard."""
    import sys

    import yaml

    sys.path.insert(0, str(ROOT / "monitoring/elk"))
    import build_kibana_monitoring as mon

    # the committed config is exactly what the generator writes (no drift, no hand edits)
    assert (ROOT / "monitoring/elk/metricbeat.yml").read_text("utf-8") == mon.metricbeat_yml()
    # every metric field is mapped up front, so Kibana knows it before its first value
    assert (ROOT / "monitoring/elk/metrics_fields.json").read_text("utf-8") == mon.fields_json()
    mapped = json.loads(mon.fields_json())["properties"]["prometheus"]["properties"]["query"]["properties"]
    assert set(mapped) == {q.name for q in mon.QUERIES}
    assert "metrics_fields.json:/setup/metrics_fields.json:ro" in (ROOT / "docker-compose.elk.yml").read_text(
        "utf-8"
    )
    names = [q.name for q in mon.QUERIES]
    assert len(names) == len(set(names))
    cfg = yaml.safe_load(mon.metricbeat_yml())
    assert {q["name"] for m in cfg["metricbeat.modules"] for q in m["queries"]} == set(names)
    assert cfg["output.logstash"]["hosts"] == ["logstash:5044"]
    # same five sections as the Grafana dashboard
    grafana = json.loads((ROOT / "monitoring/grafana/dashboards/codeguardian.json").read_text("utf-8"))
    rows = [p["title"] for p in grafana["panels"] if p["type"] == "row"]
    assert [s for s, _, _ in mon.SECTIONS] == rows
    # NaN cannot be stored: every division guards its denominator
    for q in mon.QUERIES:
        if " / (" in q.promql and "1e6" not in q.promql.split(" / (")[1][:5]:
            assert "> 0)" in q.promql or ">= 0)" in q.promql, q.name

    objs = [
        json.loads(x) for x in (ROOT / "monitoring/elk/kibana_objects.ndjson").read_text("utf-8").splitlines()
    ]
    ids = {o["id"] for o in objs}
    dash = next(o for o in objs if o["id"] == "cg-dashboard-monitoring")
    assert {r["id"] for r in dash["references"]} <= ids
    fields = json.dumps([o for o in objs if o["id"].startswith("cg-mon-")])
    for q in mon.QUERIES:
        assert f"prometheus.query.{q.name}" in fields, q.name

    # Metricbeat: no ports, no docker socket, read-only; Logstash writes metrics to their own index
    mb = yaml.safe_load((ROOT / "docker-compose.elk.yml").read_text("utf-8"))["services"]["metricbeat"]
    assert "ports" not in mb and mb["read_only"] is True and mb["cap_drop"] == ["ALL"]
    assert not any("docker.sock" in v for v in mb["volumes"])
    conf = (ROOT / "monitoring/elk/logstash/pipeline/codeguardian.conf").read_text("utf-8")
    assert '[event][module] == "prometheus"' in conf and "%{[@metadata][index]}-%{+YYYY.MM.dd}" in conf
    setup = (ROOT / "monitoring/elk/setup.sh").read_text("utf-8")
    assert '"codeguardian-logs-*", "codeguardian-metrics-*"' in setup  # writer role
    assert '"path_match": "prometheus.query.*", "mapping": {"type": "double"}' in setup
    assert '"id": "codeguardian-metrics"' in setup

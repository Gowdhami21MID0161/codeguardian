# Monitoring with Prometheus + Grafana (Docker)

> **Presenting it?** Step-by-step demo with every panel explained and the live start/stop/scan timings: [monitoring_demo.md](monitoring_demo.md).

CodeGuardian AI runs as containers. Prometheus and Grafana are pulled from Docker Hub and run next to it,
so you can watch live how many scans run, what was blocked or approved, which problems were found, and
how long scans take.

## Why we need monitoring

| Without monitoring | With monitoring |
|---|---|
| You only know a scan failed when someone complains | A dashboard shows failed scans and an alert fires |
| No idea how long scans take or if they get slower | Average and 95th-percentile scan time over time |
| No overview of what the gate decides | Blocked / approved-with-warnings / approved counts |
| AI cost is invisible | AI tokens and tool calls per scan |

- **Prometheus** (`prom/prometheus`) = the *collector*. Every 15 s it reads the numbers the app publishes at
  `http://orchestrator:8000/metrics` and stores them as a time series (history).
- **Grafana** (`grafana/grafana`) = the *dashboard*. It asks Prometheus for the numbers and draws charts.
- Both are free, open-source, the industry standard, and run anywhere Docker runs (no Azure cost or role).

```
 you ──> CodeGuardian web app (orchestrator :8000) ──> agents + MCP servers
                     │  /metrics (counts only, no code or secrets)
                     ▼  every 15 s
              Prometheus :9090  ──(stores history, alert rules)
                     ▼
               Grafana :3001  ──> "CodeGuardian AI" dashboard
```

## What the app measures

The orchestrator records one set of numbers per finished scan (`common/telemetry.py`):

| Prometheus metric | Meaning |
|---|---|
| `codeguardian_scans_total{status}` | finished scans (`approved` = scan + report OK, `failed` = fail closed) |
| `codeguardian_gate_decisions_total{decision}` | `block`, `approve_with_warnings`, `approve` (full scans: the decision the gate would make) |
| `codeguardian_findings_total{severity,category}` | validated findings |
| `codeguardian_scan_duration_seconds` | scan time (histogram: average, 95th percentile) |
| `codeguardian_llm_tokens_token_total{kind}` | AI tokens (input/output) |
| `codeguardian_tool_calls_total`, `codeguardian_a2a_calls_total` | AI tool calls, agent-to-agent calls |
| `codeguardian_validator_rejected_total` | false alarms removed by the validator agent |
| `codeguardian_report_attempts` | report builds per scan (1 = passed the accuracy check first time) |

Labels hold only counts and categories: never code, file paths, repository names or secrets.

## Files

| File | What it does |
|---|---|
| `common/telemetry.py` | adds a Prometheus exporter next to Azure Monitor (`setup(..., prometheus=True)`) |
| `services/orchestrator/app.py` | serves `/metrics` when `PROMETHEUS_METRICS=true` (off by default; on in docker compose) |
| `monitoring/prometheus.yml` | what Prometheus reads and how often (orchestrator every 15 s) |
| `monitoring/alerts.yml` | alerts: orchestrator down, 3+ failed scans in 10 min, slow scans |
| `monitoring/grafana/provisioning/` | Grafana's Prometheus data source, created automatically |
| `monitoring/grafana/dashboards/codeguardian.json` | the ready-made dashboard (17 panels) |
| `docker-compose.yml` | `prometheus` (`prom/prometheus:v3.17.0`) and `grafana` (`grafana/grafana:13.4.0`) services |

## Step by step (VS Code terminal, PowerShell)

Open the project folder in VS Code, then open a terminal with `` Ctrl+` ``.

**1. Start Docker Desktop.** Open *Docker Desktop* from the Start menu and wait until it says
*Engine running*. Check:

```powershell
docker info --format "{{.ServerVersion}}"
```

If you see `failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine`, Docker
Desktop is not running (or still starting): start it, wait, and try again.

**2. Pull the images from Docker Hub.**

```powershell
docker pull prom/prometheus:v3.17.0
```
```powershell
docker pull grafana/grafana:13.4.0
```

**3. Set the secrets for this terminal** (they live only in this terminal, never in a file):

```powershell
$env:A2A_AUTH_SECRET = -join ((48..57)+(65..90)+(97..122) | Get-Random -Count 40 | ForEach-Object {[char]$_})
```
```powershell
$env:GRAFANA_ADMIN_PASSWORD = "choose-a-password"
```
```powershell
$env:USE_LLM = "false"; $env:MEMORY_BACKEND = "memory"
```

`USE_LLM=false` runs the scans with the static analysers only (the containers have no Azure keys).
Docker compose would otherwise copy `USE_LLM=true` from your `.env` file and the AI step would fail.

**4. Build and deploy all containers** (first time: a few minutes):

```powershell
docker compose up --build -d --wait
```

This starts 11 containers: orchestrator, 5 agents, 3 MCP servers, Prometheus and Grafana.

**5. Check they are running:**

```powershell
docker compose ps
```

**6. Make some scans.** Open http://127.0.0.1:8000/ui → *New scan* → *Demo projects* → scan e.g.
`shop-api-sqli` (block), `style-warnings` (warnings), `clean-library` (approve).

**7. Prometheus:** open http://127.0.0.1:9090
- *Status → Targets*: `codeguardian-orchestrator` must be **UP**.
- *Graph*: type `codeguardian_gate_decisions_total` and click *Execute*.
- *Alerts*: the three alert rules.

**8. Grafana:** open http://127.0.0.1:3001, log in as `admin` with your password. The home page is the
*CodeGuardian AI - scans, decisions, findings* dashboard (also under *Dashboards → CodeGuardian AI*).
It refreshes every 10 s; new scans appear within ~15 s.

**9. Stop everything:**

```powershell
docker compose down
```

`docker compose down -v` also deletes the stored history and the Grafana login (next start sets the
password again).

Ports: Grafana uses **3001** on your machine because 3000 is often taken by another app
(`$env:GRAFANA_PORT = "3002"` to change it). All ports are bound to 127.0.0.1 only.

## Reading the numbers

- Grafana totals are for the **time range at the top right** (default: last 6 hours). They survive app
  restarts: every counter starts at 0 when the app starts, and the panels use `increase(...[$__range])`,
  so Prometheus' stored history is added up. Pick *Last 24 hours* or *Last 7 days* to see older scans.
- The web app's *Recent scans* list is kept in your **browser**, per address: scans run on
  `127.0.0.1:8010` (VS Code / uvicorn) are not listed on `127.0.0.1:8000` (Docker). With
  `MEMORY_BACKEND=memory` the scan details are lost when the app container restarts (they show *Expired*);
  Grafana still counts them.

## What the Prometheus page (9090) is for

Prometheus is the **collector and storage**; its own page is a technical view to check that collecting
works. You normally look at Grafana. Useful pages:

| Page | What you see | Use |
|---|---|---|
| *Status → Target health* | `codeguardian-orchestrator` **UP**, last scrape a few seconds ago | proof that Prometheus reads the app |
| *Query* | type `codeguardian_scans_total`, *Execute* → raw numbers per label | check one number by hand |
| *Alerts* | the 3 rules, green = inactive (nothing wrong), red = firing | alerting |

## Templates from grafana.com/grafana/dashboards

Two dashboards load automatically (Grafana → *Dashboards → CodeGuardian AI*):

| Dashboard | Source | Shows |
|---|---|---|
| CodeGuardian AI - scans, decisions, findings | built for this project | the app's own numbers |
| Prometheus 2.0 Overview | grafana.com template **3662** | Prometheus health: uptime, series, scrapes, memory |

**Why a downloaded JSON fails to import:** a template has a data source *placeholder*
(`"__inputs": [{"name": "DS_THEMIS", ...}]`, used as `"${DS_THEMIS}"`). On *Dashboards → New → Import* Grafana
shows a dropdown for it; if no data source is picked the import fails with
`missing dashboard input variable DS_THEMIS`. Pick **Prometheus** in that dropdown, then *Import*.

**Better (automatic, repeatable):** let the project add it, then Grafana loads it on every start:

```powershell
.\.venv\Scripts\python.exe monitoring\grafana\add_template.py "$env:USERPROFILE\Downloads\<template>.json"
```

The script fills the placeholder with our Prometheus data source, writes the dashboard to
`monitoring/grafana/dashboards/` (loaded within ~30 s, no restart) and keeps the original in
`monitoring/grafana/templates/`. Old templates (Grafana 4/5 "graph"/"singlestat" panels) are migrated by
Grafana automatically; a few panels show *N/A* where Prometheus 3 renamed a metric.

## Security choices

- `/metrics` is off unless `PROMETHEUS_METRICS=true`; in compose only Prometheus reads it on the internal
  network. On Azure Container Apps (public orchestrator) it stays off and Azure Monitor is used.
- Grafana: password from the shell, sign-up and anonymous access off, ports only on 127.0.0.1.
- Images are pinned to a version (not `latest`) so the setup is repeatable.

## How to explain it in one line

> The app counts what it does and publishes the numbers at `/metrics`; Prometheus collects them every
> 15 seconds and keeps the history and alert rules; Grafana turns them into a live dashboard. All three
> run as Docker containers, Prometheus and Grafana pulled straight from Docker Hub.

## Logs with the ELK stack, deployed on an Azure VM

Metrics (Prometheus + Grafana) answer *how many / how fast*; logs (ELK) answer *what exactly happened in
this scan*. `docker-compose.elk.yml` adds, from Docker Hub (pinned 9.5.8):

```
app containers --(JSON log lines, secrets already masked)--> Docker json-file logs (rotated 5 x 20 MB)
   Filebeat   follows only CodeGuardian containers (autodiscover: label codeguardian_logs=true)
   Logstash   parses the JSON: level, service, scan_id, logger, message; drops /health noise
   Elasticsearch  stores index codeguardian-logs-YYYY.MM.DD, deleted after 14 days
   Kibana (5601)  Discover → data view "CodeGuardian logs"   |  Grafana → "CodeGuardian AI - logs (ELK)"
```

Security: Elasticsearch requires a login; `elk-setup` creates `cg_logstash` (may only write
`codeguardian-logs-*`) and `cg_grafana` (may only read them) before Logstash/Kibana start. Only Kibana has a
port, on 127.0.0.1. Filebeat mounts the Docker log folder and socket read-only and opens no other project's logs.

### VM deployment (Ubuntu 24.04, only SSH open to your IP; 4 GB works with the small profile)

1. Azure portal: create the VM in resource group `Azure`, name `vm-cg-gowdhami`, SSH public key
   (`C:\Users\Administrator\.ssh\vm-cg-gowdhami.pub`), inbound port 22 only, source = your public IP.
2. In VS Code (PowerShell), once:
   ```powershell
   $env:GRAFANA_ADMIN_PASSWORD = "<grafana password>"
   $env:ELASTIC_PASSWORD = "<kibana password>"
   $env:SLACK_WEBHOOK_URL = "<https://hooks.slack.com/services/...>"   # optional, for Slack alerts
   .\infra\vm\deploy.ps1 -Ip <VM public IP>
   ```
   It installs Docker on the VM (`infra/vm/setup_vm.sh`), copies the project (never `.env` or keys),
   writes `~/codeguardian/.secrets.env` on the VM (chmod 600; internal passwords random), builds and starts
   all containers, and creates the Kibana data view. Re-run it after code changes (passwords are kept).
3. Open the pages: `.\infra\vm\tunnel.ps1 -Ip <VM public IP>` (keep it open), then
   App http://127.0.0.1:18000/ui · Grafana http://127.0.0.1:13001 · Prometheus http://127.0.0.1:19090 ·
   Kibana http://127.0.0.1:15601 (user `elastic`). Alerts arrive in Slack.
4. In Kibana: *Discover* → data view *CodeGuardian logs* → search e.g. `scan_id : "scan-…"` or `level : ERROR`.
5. Stop the VM in the portal when not in use (you pay per running hour).

## One command on this computer: `monitoring\start.ps1`

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\monitoring\start.ps1            # app + Prometheus, Grafana, Alertmanager, node-exporter, cAdvisor + ELK
.\monitoring\start.ps1 -NoElk     # without ELK (saves ~3 GB memory)
.\monitoring\start.ps1 -Stop      # stop everything (data is kept)
```

`-AI` switches the AI agents on in Docker (`docker-compose.ai.yml`): the Azure OpenAI / AI Search settings are read
from your gitignored `.env` into the start process only, and only the scanner, validator, report and
report-validator containers get the model key (the scanner also the search key). Without `-AI` the result page
shows step 3 *AI scan of risky files* as "Skipped: the AI is switched off". If the Azure resources are not
reachable, an AI scan fails closed (BLOCK, "scan did not complete").

The first run writes `.env.monitoring` in the project folder (gitignored, never committed or copied to the
VM) with random passwords. **Kibana**: http://127.0.0.1:5601, user `elastic`, password = the
`ELASTIC_PASSWORD` line in `.env.monitoring`. Grafana keeps the admin password it was first created with.

## Kibana: where to see errors and dashboards

http://127.0.0.1:5601, user `elastic`, password `ELASTIC_PASSWORD` in `.env.monitoring`. `start.ps1` (service
`kibana-setup`) imports `monitoring/elk/kibana_objects.ndjson` (generated by `build_kibana_objects.py`):

| Where in Kibana | What |
|---|---|
| ☰ → Analytics → **Dashboards** → *CodeGuardian - logs overview* | log lines by level over time, lines per service, errors and warnings, alerts |
| Dashboards → *CodeGuardian - scans, traces and alerts* | scans by decision, findings by severity, scan time, LLM tokens, alerts per container, the scans table, slowest trace steps, the traces table |
| ☰ → **Discover** → *Open* → *CodeGuardian - errors and warnings* | every ERROR / WARNING line (failed scans, tracebacks, firing alerts), newest first |
| Discover → *Open* → *CodeGuardian - scans* | one line per finished scan: **scan_id**, status, decision, time, findings per severity, tokens, **trace_id** |
| Discover → *Open* → *CodeGuardian - traces* | one line per trace span: **trace_id**, service, step (span_name), duration_ms |
| Discover → *Open* → *CodeGuardian - alerts* | every alert: firing (ERROR) and resolved (INFO), alert name, container |
| Discover → *Open* → *CodeGuardian - all logs* | everything; type `scan_id : "scan-…"` or `trace_id : "…"` in the search bar to follow one scan |

What each line is (`kind` field): **span** = one step of a trace (`TRACES_TO_LOGS=true` in Docker: every
finished OpenTelemetry span is written as a log line; A2A / MCP calls carry the `traceparent` header, so one
scan has **one trace_id across all agents**), **scan** = the numbers of one finished scan (the same numbers
Prometheus gets), **alert** = an alert Alertmanager also sent to Slack (Alertmanager → Logstash webhook on the
docker network), empty = a normal log line (which also carries the trace_id when written inside a span).
Machine metrics (CPU, memory per container) stay in Prometheus / Grafana: Kibana has the app's own numbers.

Every finished scan writes one summary line: **ERROR** "scan failed (fail closed): <reasons>" when it failed,
**WARNING** when parts had errors, **INFO** "scan finished" otherwise (secrets masked). Set the time picker (top
right) to a range that includes the scan.

## The Grafana dashboard in Kibana: "CodeGuardian AI - monitoring (Kibana)"

Kibana cannot read Prometheus, so **Metricbeat** 9.5.8 (official Elastic image, prometheus module, `query`
metricset) runs the **same PromQL** as the Grafana panels against Prometheus - current-state queries every
30 s, 24-hour totals every 60 s - and sends each result through Logstash to the index
`codeguardian-metrics-*` (kept 7 days). Kibana → ☰ → Analytics → **Dashboards** →
**CodeGuardian AI - monitoring (Kibana)** shows the same five sections as Grafana (Platform Health, Agent
Performance, LLM Usage and Cost, PR Gate and Quality, Errors and Logs).

```
Prometheus ──(PromQL every 30/60 s)──► Metricbeat ──► Logstash ──► codeguardian-metrics-* ──► Kibana
```

- One list (`monitoring/elk/build_kibana_monitoring.py`) generates both `metricbeat.yml` and the Kibana
  panels, so the two can't drift. Run `build_kibana_objects.py` after changing it, then `kibana-setup`.
- Tiles marked "now" (orchestrator, containers, service status, CPU/memory, alerts firing) use the last 2
  minutes; the totals use the last 24 h (Grafana uses its time picker for that). Charts draw what was stored
  over the time range you pick.
- The dashboard opens on **the last 1 hour** so the charts fill the width; widen the time picker once Metricbeat
  has collected longer. Charts start when Metricbeat started (empty to the left of that is normal), and the
  "per 5 min" / "15 min" charts sit at 0 when no scan ran recently. Every metric field is mapped up front
  (`metrics_fields.json`, generated), so no panel shows "field not found" before its first value.
- A stopped container turns its **Service status** tile red **0** after about 1-2 minutes (tested: report-agent
  stopped 07:42:09 UTC → 0 stored from 07:43:27, red tile on the next refresh).
- Metricbeat has no published port, no Docker socket, a read-only filesystem and no Linux capabilities; it
  only calls Prometheus' HTTP API. Logstash's existing writer user may write `codeguardian-metrics-*` too.

## The custom dashboard "CodeGuardian AI - monitoring"

Built for this project (not a grafana.com template) by `monitoring/grafana/build_dashboard.py`
→ `dashboards/codeguardian.json`; Grafana opens it as the home page. Five sections:

| Section | Panels |
|---|---|
| **Platform Health** | orchestrator UP, monitoring targets up, containers running, machine CPU / memory / disk, CPU and memory per container, **active alerts** (the alerts Alertmanager sends to Slack) |
| **Agent Performance** | agent calls, failed agent calls, average / 95 % scan time, average time per agent, calls per agent, average time per pipeline step, call time over time |
| **LLM Usage and Cost** | prompt / answer tokens, AI tool calls, estimated cost, cost per scan, tokens per scan, tokens and cost over time (prices per 1 M tokens are the `price_in` / `price_out` boxes at the top; default gpt-4.1-mini list price) |
| **PR Gate and Quality** | scans, blocked, approved with warnings, approved, block rate, reviewer overrides, gate decisions, findings by severity and type, false alarms removed, report builds per scan |
| **Errors and Logs** | failed scans, failed pipeline steps, failed agent calls, alerts firing, error log lines, log lines by level / service, latest errors and warnings (from Elasticsearch) |

Local Docker runs `USE_LLM=false` (no Azure keys inside the containers), so the LLM section shows 0 there; the
Azure deployment (`USE_LLM=true`) fills it. Other dashboards in the same folder: *logs (ELK)*, *Node Exporter
Full* (template 1860), *Cadvisor exporter* (template 14282), *Prometheus 2.0 Overview* (template 3662).

## Machine metrics and Slack alerts

| Question | Tool | Where to look |
|---|---|---|
| Is the machine / a container short of CPU, memory or disk? | **node-exporter** v1.13.1 (machine) and **cAdvisor** 0.57.0 (per container) → Prometheus | dashboard section *Platform Health*; *Node Exporter Full*, *Cadvisor exporter* |
| Who is told when something breaks? | **Alertmanager** v0.35.1 → **Slack** (+ Kibana) | your Slack channel; *Active alerts* table; Grafana → Alerting; Kibana *CodeGuardian - alerts*. Alertmanager runs in the background with no page of its own |

cAdvisor sees every container on the Docker host, but Prometheus keeps only those of the `codeguardian`
compose project (`metric_relabel_configs`), so other projects on the same machine are not stored.

### Slack alerts

1. Slack account and workspace: sign in at https://slack.com (or create a free workspace), create a channel,
   e.g. `#codeguardian-alerts`.
2. https://api.slack.com/apps → *Create New App* → *From scratch* → name `CodeGuardian alerts`, your workspace
   → *Incoming Webhooks* → switch **On** → *Add New Webhook to Workspace* → pick the channel → *Allow* →
   copy the URL (`https://hooks.slack.com/services/...`). It is a password: never put it in git.
3. This computer: `$env:SLACK_WEBHOOK_URL = "<url>"` then `.\monitoring\start.ps1` (saves it in
   `.env.monitoring`). VM: set the same variable and re-run `infra\vm\deploy.ps1` (kept in
   `~/codeguardian/.slack.env`, chmod 600).
4. Test alert:
   ```powershell
   docker exec codeguardian-alertmanager-1 amtool alert add CodeGuardianTest severity=info --annotation='summary="Test alert from CodeGuardian AI"' --alertmanager.url=http://localhost:9093
   ```
   After ~30 s the channel shows ":rotating_light: FIRING: CodeGuardianTest", and "RESOLVED" later.

Rules (`monitoring/alerts.yml`): OrchestratorDown, ScansFailing, SlowScans, ScanBlocked (info: a scan was
blocked), HighCpu (> 85 % for 5 min), LowMemory (< 10 % free), DiskAlmostFull (< 10 %), ContainerDown,
ContainerHighMemory (> 1.5 GB). Prometheus evaluates them every 15 s; Alertmanager groups them, sends one
Slack message, repeats every 4 h while firing, and sends "resolved" when they stop.

### When something stops

Stop any container, e.g. `docker stop codeguardian-scanner-agent-1`:

| Where | What you see | When |
|---|---|---|
| Grafana → *Platform Health* → **Service status** | the `scanner-agent` tile turns red **DOWN**; *Containers running* drops by 1 | ~1 min |
| Grafana → *Active alerts* table, Prometheus → Alerts | **ContainerDown** firing for `scanner-agent` | ~1-1.5 min |
| Slack | ":rotating_light: FIRING: ContainerDown (critical) • Container scanner-agent is DOWN" | ~30 s later |
| Kibana → *CodeGuardian - alerts* / *errors and warnings* | ERROR "ALERT firing: ContainerDown - Container scanner-agent is DOWN" | same time |

`docker start codeguardian-scanner-agent-1` → tile UP again, alert resolved, Slack ":white_check_mark: RESOLVED",
Kibana INFO "ALERT resolved" (within ~5 min). Stopping the orchestrator also fires **OrchestratorDown**.
Tested 18 Dec 2026: stop at 06:34:48 → firing 06:36:00 → start → resolved 06:41:00.

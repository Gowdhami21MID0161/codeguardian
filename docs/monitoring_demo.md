# CodeGuardian AI — monitoring demo script (Grafana, Kibana, Slack)

A script to **show and explain** every monitoring screen, and to **prove live** that it updates when a
scan runs and when a service stops and starts. About 15–20 minutes. Times below are from real runs on
18 Dec 2026 (UTC; India = UTC + 5:30).

---

## 0. Before you start (5 min before the demo)

```powershell
.\monitoring\start.ps1 -AI
```

Open these browser tabs, in this order:

| Tab | URL | Log in |
|---|---|---|
| 1. Web app | http://127.0.0.1:8000/ui | – |
| 2. Grafana | http://127.0.0.1:3001 → opens **CodeGuardian AI - monitoring** | `admin` + your Grafana password |
| 3. Kibana | http://127.0.0.1:5601 → ☰ → Dashboards | `elastic` + `ELASTIC_PASSWORD` from `.env.monitoring` |
| 4. Slack | your alerts channel (the one the webhook posts to) | your Slack account |
| 5. Terminal | VS Code terminal, to stop/start a container | – |

Checks: Grafana *Service status* all green, *Active alerts* empty; Kibana time picker **Last 1 hour**
(monitoring) / **Last 24 hours** (logs). If a Kibana dashboard looks old, close the tab and reopen it.

**One sentence to open with:**
> "CodeGuardian has three windows on the system: **Grafana** for numbers over time, **Kibana** for every log
> line, trace and the same numbers, and **Slack** so a person is told when something breaks — without
> opening any dashboard."

---

## 1. How the data flows (say this with the diagram)

```
            every 15 s                          every 15 s                 30 s / 5 min
services ──/metrics──► Prometheus ──rules──► Alertmanager ──────────────────► Slack
   │                       │                       └────────webhook──────────► Logstash ─┐
   │                       └──(same queries, every 30/60 s)── Metricbeat ────► Logstash ─┤
   │                       └──────────────────────────────────────────────────► Grafana   │
   └──JSON log lines──► Filebeat ──► Logstash ──► Elasticsearch ◄───────────────────────┘
                                                        └────────────────────────────► Kibana
```

| Tool | Job | Refreshes |
|---|---|---|
| **Prometheus** | collects numbers from the orchestrator, cAdvisor (containers), node-exporter (machine) every **15 s**; checks the alert rules every **15 s** | – |
| **Grafana** | draws Prometheus numbers | every **30 s** (logs dashboard 10 s) |
| **Alertmanager** | turns firing rules into messages: **Slack** + **Kibana** (no web page of its own) | waits 30 s to group, re-checks every 5 min |
| **Filebeat → Logstash → Elasticsearch** | every log line of every CodeGuardian container, secrets already masked | seconds |
| **Metricbeat** | runs Grafana's queries against Prometheus and stores the answers, so Kibana shows the same numbers | 30 s (now) / 60 s (24 h totals) |
| **Kibana** | searches logs, traces, scans, alerts; also the monitoring dashboard | every **30 s** |

---

## 2. Tour of Grafana — *CodeGuardian AI - monitoring* (tab 2)

Time picker top right (default **Last 6 hours**) sets the window for the totals. Each grey row title folds
a section open/closed. Hover **ⓘ** on any panel for its one-line meaning.

### 2.1 Platform Health — "is everything running?"
| Panel | What it means | Healthy looks like |
|---|---|---|
| **Orchestrator** | Can Prometheus reach the orchestrator (the brain)? | green **UP** |
| **Monitoring targets up** | How many monitored services answer (orchestrator, node-exporter, cAdvisor, Alertmanager, Prometheus) | **5** |
| **Containers running** | CodeGuardian containers seen in the last minute | **19** with ELK (app 9 + monitoring + ELK + Metricbeat) |
| **Machine CPU / memory / Disk used** | The computer/VM as a whole | green; alerts at > 85 % CPU, < 10 % memory or disk free |
| **Service status** | One tile per container: green **UP** / red **DOWN** | all green |
| **CPU per container / Memory per container** | Who uses the machine; one line per service | Elasticsearch is the biggest (normal) |
| **Active alerts** | Alerts firing now — the same ones Slack gets | empty table |

### 2.2 Agent Performance — "how fast is the AI pipeline?"
| Panel | What it means |
|---|---|
| **Agent calls / Failed agent calls** | Calls from the orchestrator to the agents (scanner, validator, report, report validator, PR gate); failed = no answer after one retry → the scan fails closed (BLOCK) |
| **Average scan time / Slowest scans (95 %)** | Typical scan time; 95 % of scans are faster than the second number |
| **Average agent call / Pipeline steps run** | Time per agent call; LangGraph steps run (prepare repo, scan, validate, report, …) |
| **Average time per agent / Calls per agent** | Which agent is slowest / busiest (the scanner usually: it runs the analysers and the AI) |
| **Average time per pipeline step** | Where a scan spends its time, step by step |
| **Scan duration / Agent call time over time** | The same, as lines over time (15-minute window) |

### 2.3 LLM Usage and Cost — "what does the AI cost?"
| Panel | What it means |
|---|---|
| **Tokens in (prompt) / Tokens out (answer)** | Text sent to / produced by gpt-4.1-mini |
| **AI tool calls** | Tools the scanner agent used (read a file, search the knowledge base) |
| **Estimated cost / Cost per scan / Tokens per scan** | Tokens × price per 1 M tokens (boxes `price_in` / `price_out` at the top) |
| **Tokens over time / Estimated cost over time** | Usage per 5 minutes / USD per hour |

All 0 if the stack was started **without** `-AI` (then only the static analysers run).

### 2.4 PR Gate and Quality — "what did the gate decide?"
| Panel | What it means |
|---|---|
| **Scans finished / Blocked / Approved with warnings / Approved / Block rate** | Gate results. Rules are in code, not the AI: critical/major vulnerability, bug or error → BLOCK; only minor → approve with warnings; nothing → approve; scan failed → BLOCK |
| **Reviewer overrides** | A person approved a blocked PR (reason + user + time stored) |
| **Gate decisions** | Donut of block / warnings / approve |
| **Findings by severity / by type** | critical · major · minor · info; vulnerability · bug · error · code smell |
| **Scans over time** | Results per 5 minutes |
| **False alarms removed** | Findings the validator agent proved were not real |
| **Report builds per scan** | 1 = first report passed the report validator; more = it was rebuilt (max 3) |
| **Validated findings / Agent calls per scan** | Totals for the time range |

### 2.5 Errors and Logs — "what went wrong?"
| Panel | What it means |
|---|---|
| **Scans failed (fail closed)** | Crashed / timed out / report rejected → blocked for safety |
| **Failed pipeline steps / Failed agent calls** | Where the failure happened |
| **Alerts firing** | Count of alerts firing now |
| **Error log lines / Log lines / by level / per service** | Read from Elasticsearch (the logs) |
| **Latest errors and warnings** | Newest ERROR / WARNING lines; click one for scan_id, service, … |

Other Grafana dashboards (Dashboards → folder): **logs (ELK)** — search box + log counts + latest lines + one
row per scan; **Node Exporter Full** (machine detail), **Cadvisor exporter** (container detail),
**Prometheus 2.0 Overview** (Prometheus itself).

---

## 3. Tour of Kibana (tab 3) — ☰ → Analytics → Dashboards

### 3.1 *CodeGuardian - logs overview* — everything on one page
| Panel | What it means |
|---|---|
| **Scans by gate decision** | Scans over time, coloured by block / warnings / approve |
| **Log lines by level over time** | INFO / WARNING / ERROR bars; a red bar = something failed then |
| **Log lines per service** | Which container writes the most |
| **CodeGuardian - scans** | One row per scan: **scan_id**, status, decision, time, findings, tokens, **trace_id** |
| **CodeGuardian - errors and warnings** | Failed scans, crashes, firing alerts |
| **CodeGuardian - alerts** | Every alert: firing (ERROR) and resolved (INFO) — the same as Slack |
| **CodeGuardian - all logs** | Every normal log line |
| **CodeGuardian - traces** | Every timed step of every scan |

### 3.2 *CodeGuardian - scans, traces and alerts*
Scans by decision, findings by severity, average scan time, LLM tokens, alerts per container, the scans
table, **slowest steps in traces**, the traces table and the alerts table.

### 3.3 *CodeGuardian AI - monitoring (Kibana)*
The Grafana dashboard rebuilt in Kibana from the **same Prometheus queries** (Metricbeat). Same 5 sections
(section 2 above). Differences to say out loud: tiles = **last 24 h** (or "now" for health), the time picker
only changes the charts; about 30–60 s behind Grafana.

### 3.4 Searching one scan (Discover) — show this live
☰ → **Discover**, data view **CodeGuardian logs**, time **Last 24 hours**, then type and press Enter:

| Show | Type |
|---|---|
| everything one scan logged | `scan_id : "scan-…"` |
| its summary line | `scan_id : "scan-…" and kind : "scan"` |
| every step across all agents | `trace_id : "…"` (copy it from the scans table) |
| only timings | `trace_id : "…" and kind : "span"` |
| failures | `level : "ERROR"` |
| alerts for one container | `kind : "alert" and service : "scanner-agent"` |

Explain the IDs: **scan_id** = one scan (shown in the web app). **trace_id** = the same scan followed through
every agent call, file read and tool call, with how long each took.

---

## 4. Slack (tab 4)

What a message looks like:

> :rotating_light: **FIRING: ContainerDown (critical)**
> • Container scanner-agent is DOWN (stopped or crashed) [scanner-agent]
> CodeGuardian AI monitoring - Grafana "CodeGuardian AI - monitoring", Kibana "CodeGuardian - alerts".

and later

> :white_check_mark: **RESOLVED: ContainerDown (critical)** • Container scanner-agent is DOWN … [scanner-agent]

| Alert | Severity | When |
|---|---|---|
| ContainerDown | critical | a container not seen for 60 s |
| OrchestratorDown | critical | orchestrator not answering for 1 min |
| ScansFailing | warning | 3+ failed scans in 10 min |
| SlowScans | warning | 95 % of scans over 10 min, for 5 min |
| HighCpu / LowMemory / DiskAlmostFull | warning | > 85 % CPU 5 min / < 10 % memory / < 10 % disk |
| ContainerHighMemory | warning | a container over 1.5 GB for 10 min (Elasticsearch sometimes — harmless) |
| ScanBlocked | info | a scan was blocked in the last 5 min |

Rules: one message per alert and container; reminder every 4 h while still firing; RESOLVED when it stops.
The webhook posts to **one fixed channel** (chosen when the webhook was created).

---

## 5. Live demo A — run a scan and watch it appear everywhere

**Do:** tab 1 → *New scan* → demo project **shop-api-sqli** → Scan. Note the scan_id. (≈ 30–60 s.)

| Time after "Scan" | Where | What changes |
|---|---|---|
| immediately | Kibana *logs overview* → all logs | new INFO lines from orchestrator, scanner-agent, repo-mcp, analysis-mcp … (refresh / 30 s) |
| ≈ 30–60 s | web app | verdict **BLOCK** + reasons (SQL injection) |
| + ≤ 45 s | Grafana | *Scans finished* +1, *Blocked* +1, *Findings by severity* grows, *Average scan time*, *Calls per agent*, *Tokens in/out* (with `-AI`) |
| + ≈ 10 s | Kibana | *CodeGuardian - scans* gets a row with the scan_id, decision `block`, 19 findings, trace_id |
| + ≈ 30–60 s | Slack | ":rotating_light: FIRING: ScanBlocked (info) • A scan was BLOCKED by the gate …" |
| + ≤ 90 s | Kibana *monitoring (Kibana)* | same tiles as Grafana go up |
| ≈ 5 min later | Slack | ":white_check_mark: RESOLVED: ScanBlocked" (no blocked scan in the last 5 min) |

**Then:** Kibana → Discover → `scan_id : "<your scan id>"` → copy its trace_id → `trace_id : "<…>"` →
show every agent step and its `duration_ms`.

**Say:** "One scan → numbers in Grafana, every log line and step in Kibana, and a Slack note that it was
blocked. The decision itself comes from rules in code; the AI only explains and validates."

---

## 6. Live demo B — stop a service, watch it go DOWN, start it, watch it recover

**Do (tab 5):**
```powershell
docker stop codeguardian-scanner-agent-1
```
Wait **2 minutes** (a short stop never alerts: a container must be unseen for 60 s first).

| Time after stop | Where | What you see |
|---|---|---|
| ≈ 60–75 s | Grafana *Service status* | `scanner-agent` tile turns red **DOWN**; *Containers running* −1 |
| ≈ 70 s | Grafana *Active alerts*, *Alerts firing* | **ContainerDown — scanner-agent** (critical) |
| ≈ 70–80 s | Kibana *alerts* / *errors and warnings* | ERROR "ALERT firing: ContainerDown - Container scanner-agent is DOWN" |
| ≈ 70–100 s | **Slack** | ":rotating_light: FIRING: ContainerDown (critical) • Container scanner-agent is DOWN [scanner-agent]" |
| ≈ 80–120 s | Kibana *monitoring (Kibana)* | scanner-agent tile red **0**; containers −1 |

Real run: stop **08:12:36** → firing sent **08:13:45** (69 s).

**Optional while it is down:** start a scan in the web app → it **fails closed (BLOCK)**: the orchestrator
gets no answer, retries once, then refuses to approve. Grafana *Scans failed* and *Failed agent calls* +1,
Kibana ERROR "scan failed (fail closed): …". **Say:** "If a part is broken, nothing gets approved."
Also: the **Orchestrator** tile stays **UP** — each service is watched separately, so you see exactly which
part broke.

**Then start it:**
```powershell
docker start codeguardian-scanner-agent-1
```

| Time after start | Where | What you see |
|---|---|---|
| ≈ 15–45 s | Grafana | tile green **UP**, containers +1 |
| ≈ 30–90 s | Kibana *monitoring (Kibana)* | tile green **1** |
| ≈ 1–5 min | Slack + Kibana alerts | ":white_check_mark: RESOLVED: ContainerDown … [scanner-agent]" / INFO "ALERT resolved" |

Real run: start **08:16:44** → resolved sent **08:18:45**. (RESOLVED waits for Alertmanager's 5-minute
group check, so it can take up to 5 min.)

**Stopping the orchestrator** (`docker stop codeguardian-orchestrator-1`) additionally fires
**OrchestratorDown**, the *Orchestrator* tile turns DOWN and the web app stops answering. Start it again
with `docker start codeguardian-orchestrator-1`.

---

## 7. Questions you may get

| Question | Answer |
|---|---|
| Why both Grafana and Kibana? | Grafana = numbers over time (Prometheus). Kibana = full-text search of every log line, trace and alert, plus the same numbers. Logs answer *why*, metrics answer *how much / how fast*. |
| Why does it take a minute? | Prometheus collects every 15 s; a container must be unseen for 60 s (so a quick restart is not an alarm); Alertmanager waits 30 s to group alerts into one message. |
| Is the Slack webhook safe? | It lives only in the gitignored `.env.monitoring`; inside the container it is a private file in memory, removed from the environment. Never in git or images. |
| Are secrets in the logs? | No: logs are masked when written (`common/logging.py`) and checked in Elasticsearch (0 secrets). |
| What if Slack is down? | Alerts still show in Grafana (*Active alerts*) and Kibana (*CodeGuardian - alerts*); Alertmanager retries. |
| What is a trace? | The path of one scan through every service, with the time of each step; one `trace_id` per scan. |
| Does monitoring see other projects on the machine? | No: Prometheus keeps only the `codeguardian` containers, Filebeat ships only containers labelled `codeguardian_logs=true`. |

## 8. If something does not show

| Symptom | Fix |
|---|---|
| Kibana dashboard looks old / panels missing | close the tab and reopen it (Kibana keeps a copy per tab) |
| Kibana panel empty | widen the time picker; "per 5 min" charts are 0 when no scan ran recently |
| No Slack message | stop for **≥ 2 min**; look in the webhook's channel (api.slack.com/apps → app → Incoming Webhooks shows it); a still-firing alert is only repeated after 4 h |
| LLM panels 0 | start with `.\monitoring\start.ps1 -AI` |
| Grafana tile still UP right after `docker stop` | wait 60–75 s and let it refresh (30 s) |

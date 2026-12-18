#!/usr/bin/env bash
# One-shot ELK setup. Idempotent.
#   setup.sh elasticsearch   (service elk-setup, before logstash/kibana start)
#   setup.sh kibana          (service kibana-setup, after kibana is up)
#  - kibana_system password (Kibana's own connection)
#  - cg_logstash: may only write codeguardian-logs-* / codeguardian-metrics-*;  cg_grafana: may only read logs
#  - index template (keyword fields for filtering) + 14-day retention
#  - Kibana data view "CodeGuardian logs", saved searches and dashboard (kibana_objects.ndjson)
set -euo pipefail
ES=http://elasticsearch:9200
KB=http://kibana:5601
AUTH="elastic:${ELASTIC_PASSWORD}"

MODE="${1:-elasticsearch}"

if [ "$MODE" = kibana ]; then
  echo "waiting for Kibana..."
  until [ "$(curl -s -o /dev/null -w '%{http_code}' -u "$AUTH" "$KB/api/status")" = 200 ]; do sleep 5; done
  curl -fsS -u "$AUTH" -X POST "$KB/api/data_views/data_view" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
    -d '{"data_view": {"id": "codeguardian-logs", "title": "codeguardian-logs-*", "name": "CodeGuardian logs",
                       "timeFieldName": "@timestamp"}, "override": true}' >/dev/null
  echo "ok  Kibana data view 'CodeGuardian logs'"
  curl -fsS -u "$AUTH" -X POST "$KB/api/data_views/data_view" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
    -d '{"data_view": {"id": "codeguardian-metrics", "title": "codeguardian-metrics-*", "name": "CodeGuardian metrics",
                       "timeFieldName": "@timestamp"}, "override": true}' >/dev/null
  echo "ok  Kibana data view 'CodeGuardian metrics'"
  # saved searches + charts + dashboard "CodeGuardian - logs overview" (build_kibana_objects.py)
  out=$(curl -fsS -u "$AUTH" -X POST "$KB/api/saved_objects/_import?overwrite=true" -H 'kbn-xsrf: true' \
    -F "file=@/setup/kibana_objects.ndjson")
  echo "$out" | grep -q '"success":true' || { echo "Kibana import failed: $out" >&2; exit 1; }
  echo "ok  Kibana searches + dashboard 'CodeGuardian - logs overview'"
  exit 0
fi

echo "waiting for Elasticsearch..."
until curl -fs -u "$AUTH" "$ES/_cluster/health?wait_for_status=yellow&timeout=5s" >/dev/null; do sleep 3; done

call() {  # method path json
  curl -fsS -u "$AUTH" -X "$1" "$ES$2" -H 'Content-Type: application/json' -d "$3" >/dev/null
  echo "ok  $1 $2"
}

call POST /_security/user/kibana_system/_password "{\"password\":\"${KIBANA_SYSTEM_PASSWORD}\"}"
call PUT /_security/role/cg_log_writer '{
  "cluster": ["monitor"],
  "indices": [{"names": ["codeguardian-logs-*", "codeguardian-metrics-*"],
               "privileges": ["create_index", "create_doc", "write", "auto_configure", "view_index_metadata"]}]}'
call PUT /_security/user/cg_logstash "{\"password\":\"${LOGSTASH_WRITER_PASSWORD}\",\"roles\":[\"cg_log_writer\"]}"
call PUT /_security/role/cg_log_reader '{
  "indices": [{"names": ["codeguardian-logs-*"], "privileges": ["read", "view_index_metadata"]}]}'
call PUT /_security/user/cg_grafana "{\"password\":\"${GRAFANA_ES_PASSWORD}\",\"roles\":[\"cg_log_reader\"]}"

call PUT /_ilm/policy/codeguardian-logs '{
  "policy": {"phases": {"hot": {"actions": {}},
                        "delete": {"min_age": "14d", "actions": {"delete": {}}}}}}'
call PUT /_index_template/codeguardian-logs '{
  "index_patterns": ["codeguardian-logs-*"],
  "template": {
    "settings": {"number_of_replicas": 0, "index.lifecycle.name": "codeguardian-logs"},
    "mappings": {
      "dynamic_templates": [{"strings": {"match_mapping_type": "string",
                                         "mapping": {"type": "keyword", "ignore_above": 1024}}}],
      "properties": {
        "@timestamp": {"type": "date"},
        "message": {"type": "text"},
        "level": {"type": "keyword"},
        "service": {"type": "keyword"},
        "logger": {"type": "keyword"},
        "scan_id": {"type": "keyword"},
        "trace_id": {"type": "keyword"},
        "span_id": {"type": "keyword"},
        "parent_span_id": {"type": "keyword"},
        "kind": {"type": "keyword"},
        "span_name": {"type": "keyword"},
        "duration_ms": {"type": "float"},
        "duration_s": {"type": "float"},
        "tokens_input": {"type": "long"},
        "tokens_output": {"type": "long"},
        "findings_total": {"type": "long"},
        "findings_critical": {"type": "long"},
        "findings_major": {"type": "long"},
        "findings_minor": {"type": "long"},
        "findings_info": {"type": "long"}
      }}}}'

# existing daily indices get the new fields too (only fields not mapped yet; ignore conflicts)
curl -sS -u "$AUTH" -X PUT "$ES/codeguardian-logs-*/_mapping" -H 'Content-Type: application/json' \
  -d '{"properties": {"trace_id": {"type": "keyword"}, "span_id": {"type": "keyword"}, "parent_span_id": {"type": "keyword"}, "kind": {"type": "keyword"}, "span_name": {"type": "keyword"}, "duration_ms": {"type": "float"}, "duration_s": {"type": "float"}, "tokens_input": {"type": "long"}, "tokens_output": {"type": "long"}, "findings_total": {"type": "long"}, "findings_critical": {"type": "long"}, "findings_major": {"type": "long"}, "findings_minor": {"type": "long"}, "findings_info": {"type": "long"}}}' >/dev/null || true

# Prometheus query results from Metricbeat (Kibana "CodeGuardian AI - monitoring (Kibana)"): 7 days.
# Values are always double (a first value of 0 would otherwise map the field as long and cut 0.5 to 0).
call PUT /_ilm/policy/codeguardian-metrics '{
  "policy": {"phases": {"hot": {"actions": {}},
                        "delete": {"min_age": "7d", "actions": {"delete": {}}}}}}'
# every metric field, declared up front (generated: build_kibana_monitoring.py -> metrics_fields.json)
call PUT /_component_template/codeguardian-metrics-fields "{\"template\": {\"mappings\": $(cat /setup/metrics_fields.json)}}"
curl -sS -u "$AUTH" -X PUT "$ES/codeguardian-metrics-*/_mapping" -H 'Content-Type: application/json' \
  --data-binary @/setup/metrics_fields.json >/dev/null || true  # indices that already exist
call PUT /_index_template/codeguardian-metrics '{
  "index_patterns": ["codeguardian-metrics-*"],
  "composed_of": ["codeguardian-metrics-fields"],
  "template": {
    "settings": {"number_of_replicas": 0, "index.lifecycle.name": "codeguardian-metrics"},
    "mappings": {
      "dynamic_templates": [
        {"values": {"path_match": "prometheus.query.*", "mapping": {"type": "double"}}},
        {"strings": {"match_mapping_type": "string", "mapping": {"type": "keyword", "ignore_above": 1024}}}],
      "properties": {"@timestamp": {"type": "date"}}}}}'

echo "Elasticsearch setup done"

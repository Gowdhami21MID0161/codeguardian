import json
import logging

from common.config import Settings
from common.logging import JsonFormatter, mask_secrets, scan_context


def test_settings_env_overrides_and_limits(monkeypatch):
    monkeypatch.setenv("CHAT_DEPLOYMENT", "chat-test")
    monkeypatch.setenv("MAX_FILES", "7")
    s = Settings(_env_file=None)
    assert s.chat_deployment == "chat-test"
    assert s.max_files == 7
    assert s.max_report_retries == 2


def test_settings_reads_bom_env_file(tmp_path):
    env = tmp_path / "outputs.env"
    env.write_text("AOAI_ENDPOINT=https://example.openai.azure.com/\n", encoding="utf-8-sig")
    s = Settings(_env_file=env)
    assert s.aoai_endpoint == "https://example.openai.azure.com/"


def test_endpoint_pasted_with_path_is_normalised(monkeypatch):
    monkeypatch.setenv("AOAI_ENDPOINT", "https://x.services.ai.azure.com/openai/v1/responses")
    assert Settings(_env_file=None).aoai_endpoint == "https://x.services.ai.azure.com/"


def test_secret_is_not_printed(monkeypatch):
    monkeypatch.setenv("WEBHOOK_SECRET", "super-secret-value")
    s = Settings(_env_file=None)
    assert "super-secret-value" not in repr(s)
    assert s.webhook_secret.get_secret_value() == "super-secret-value"


def test_mask_secrets():
    text = (
        "token=ghp_abcdefghijklmnopqrstuvwxyz123456 password: hunter2 ok"  # gitleaks:allow (fake test value)
    )
    masked = mask_secrets(text)
    assert "ghp_abc" not in masked and "hunter2" not in masked
    assert masked.endswith("ok")


def test_json_log_has_scan_id_and_masks():
    rec = logging.makeLogRecord(
        {"name": "t", "levelname": "INFO", "msg": "api_key=abc123", "repo": "org/app"}
    )
    with scan_context("scan-42"):
        line = json.loads(JsonFormatter().format(rec))
    assert line["scan_id"] == "scan-42"
    assert line["repo"] == "org/app"
    assert "abc123" not in line["msg"]

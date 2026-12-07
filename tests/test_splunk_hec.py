"""Tests for the real Splunk HEC client (src/splunk.py).

All HTTP is mocked by patching src.splunk._hec_request — no network is
used and no live Splunk instance is needed. A live connection can only
be verified on the user's PC; see docs/SPLUNK_SETUP.md.
"""
import os
import sys
import urllib.error

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import src.splunk as splunk
from src.splunk import SplunkHECClient, get_status, hec_config, integration_status


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    monkeypatch.delenv("SPLUNK_HEC_TOKEN", raising=False)
    monkeypatch.delenv("SPLUNK_HEC_URL", raising=False)
    monkeypatch.delenv("SPLUNK_VERIFY_SSL", raising=False)
    splunk._LAST_TEST = None
    yield
    splunk._LAST_TEST = None


def _client(monkeypatch, token="test-token-123"):
    monkeypatch.setenv("SPLUNK_HEC_TOKEN", token)
    return SplunkHECClient()


def test_hec_config_defaults_no_token():
    cfg = hec_config()
    assert cfg["url"] == "https://localhost:8088"
    assert cfg["token"] == ""
    assert cfg["verify_ssl"] is False
    assert cfg["index"] == "sec_lab"
    assert cfg["sourcetype"] == "cyber:grc"


def test_hec_config_from_env(monkeypatch):
    monkeypatch.setenv("SPLUNK_HEC_URL", "https://splunk.example.com:8088/")
    monkeypatch.setenv("SPLUNK_HEC_TOKEN", "abc")
    monkeypatch.setenv("SPLUNK_VERIFY_SSL", "true")
    cfg = hec_config()
    assert cfg["url"] == "https://splunk.example.com:8088"  # trailing slash stripped
    assert cfg["token"] == "abc"
    assert cfg["verify_ssl"] is True


def test_client_event_url_trailing_slash(monkeypatch):
    monkeypatch.setenv("SPLUNK_HEC_URL", "https://host:8088/")
    monkeypatch.setenv("SPLUNK_HEC_TOKEN", "t")
    c = SplunkHECClient()
    assert c.event_url() == "https://host:8088/services/collector/event"
    assert c.health_url() == "https://host:8088/services/collector/health"


def test_build_payload_fields(monkeypatch):
    c = _client(monkeypatch)
    payload = c.build_payload({"event_type": "failed_login", "user": "alice"})
    assert payload["sourcetype"] == "cyber:grc"
    assert payload["index"] == "sec_lab"
    assert payload["host"] == "securegrc"
    assert payload["source"] == "securegrc"
    assert payload["event"]["event_type"] == "failed_login"
    assert isinstance(payload["time"], int)


def test_send_event_no_token_is_simulated(monkeypatch):
    calls = []
    monkeypatch.setattr(splunk, "_hec_request", lambda *a, **k: calls.append(a) or (200, {}))
    c = SplunkHECClient()
    assert c.configured is False
    result = c.send_event({"event_type": "failed_login"})
    assert result == {"sent": False, "mode": "SIMULATED",
                      "reason": "SPLUNK_HEC_TOKEN is not set — event kept locally only."}
    assert calls == []  # nothing was sent anywhere


def test_send_event_success(monkeypatch):
    captured = {}

    def fake(method, url, token, payload, verify_ssl, timeout=10):
        captured.update(method=method, url=url, token=token, payload=payload)
        return 200, {"text": "Success", "code": 0}

    monkeypatch.setattr(splunk, "_hec_request", fake)
    c = _client(monkeypatch)
    result = c.send_event({"event_type": "failed_login", "user": "alice"})
    assert result["sent"] is True and result["mode"] == "REAL"
    assert captured["method"] == "POST"
    assert captured["url"] == "https://localhost:8088/services/collector/event"
    assert captured["token"] == "test-token-123"
    assert captured["payload"]["event"]["user"] == "alice"


def test_send_event_http_error(monkeypatch):
    def fake(*a, **k):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(splunk, "_hec_request", fake)
    c = _client(monkeypatch)
    result = c.send_event({"event_type": "failed_login"})
    assert result["sent"] is False and result["mode"] == "REAL"
    assert "connection refused" in result["error"]


def test_test_connection_success_sets_real(monkeypatch):
    def fake(method, url, token, payload, verify_ssl, timeout=10):
        assert method == "GET"
        assert url.endswith("/services/collector/health")
        return 200, {"text": "HEC is healthy"}

    monkeypatch.setattr(splunk, "_hec_request", fake)
    c = _client(monkeypatch)
    result = c.test_connection()
    assert result["ok"] is True
    assert get_status()["mode"] == "REAL"
    assert integration_status()["mode"] == "REAL"
    assert get_status()["connected"] is True


def test_test_connection_no_token(monkeypatch):
    c = SplunkHECClient()
    result = c.test_connection()
    assert result["ok"] is False
    assert "SPLUNK_HEC_TOKEN" in result["detail"]
    assert get_status()["mode"] == "SIMULATED"


def test_test_connection_failure_reports_error(monkeypatch):
    def fake(*a, **k):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(splunk, "_hec_request", fake)
    c = _client(monkeypatch)
    result = c.test_connection()
    assert result["ok"] is False
    assert "connection refused" in result["detail"]
    assert get_status()["mode"] == "SIMULATED"


def test_send_incident_wraps_fields(monkeypatch):
    captured = {}

    def fake(method, url, token, payload, verify_ssl, timeout=10):
        captured["payload"] = payload
        return 200, {"text": "Success", "code": 0}

    monkeypatch.setattr(splunk, "_hec_request", fake)
    c = _client(monkeypatch)
    result = c.send_incident({"id": "INC-001", "title": "Brute force", "severity": "High",
                              "status": "Open", "source": "splunk", "risk_id": "R-001",
                              "control_id": "C-01", "evidence_ref": "ev-1",
                              "detected_date": "2026-12-01"})
    assert result["sent"] is True
    event = captured["payload"]["event"]
    assert event["event_type"] == "incident"
    assert event["incident_id"] == "INC-001"
    assert event["severity"] == "High"
    assert event["risk_id"] == "R-001"
    assert event["control_id"] == "C-01"


def test_get_status_unverified_token_is_simulated(monkeypatch):
    _client(monkeypatch)  # token set, but no test run
    status = get_status()
    assert status["mode"] == "SIMULATED"
    assert status["token_configured"] is True
    assert "not been verified" in status["note"]

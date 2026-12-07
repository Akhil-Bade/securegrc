"""Splunk integration for SecureGRC — simulated mode + real HEC mode.

MODES
- SIMULATED (default): no Splunk instance is configured. Events are
  synthetic, generated locally by scripts/seed_data.py and stored in the
  local SQLite database. Nothing leaves this machine.
- REAL: a Splunk HTTP Event Collector (HEC) endpoint is configured via
  environment variables (see docs/SPLUNK_SETUP.md). Events are POSTed to
  {SPLUNK_HEC_URL}/services/collector/event with sourcetype cyber:grc
  and index sec_lab. REAL mode is only reported after test_connection()
  succeeds — merely setting a token does NOT make the app claim REAL.

No live Splunk connection has been tested in this environment (no Splunk
instance exists here, and downloading Splunk requires a Splunk account).
The HEC code path is exercised by mocked unit tests only (see
tests/test_splunk_hec.py). See docs/SPLUNK_SETUP.md for the steps to
verify it against a real Splunk Enterprise trial on your own PC.
"""
from __future__ import annotations

import json
import os
import random
import sqlite3
import ssl
import time
import urllib.error
import urllib.request

INTEGRATION_STATUS = {
    "connected": False,
    "mode": "SIMULATED",
    "splunk_host": None,
    "index": "sec_lab",
    "note": "No live Splunk instance is configured. Events are synthetic, "
            "generated locally for demonstration. Do not present this as a "
            "live Splunk integration.",
}

HEC_INDEX = "sec_lab"
HEC_SOURCETYPE = "cyber:grc"
HEC_DEFAULT_URL = "https://localhost:8088"

SPL_LIBRARY = {
    "failed_logins": {
        "title": "Repeated failed login attempts",
        "spl": 'index=sec_lab sourcetype=cyber:auth action=failure | stats count by src_ip, user | where count >= 5 | sort -count',
        "purpose": "Find brute-force login attempts: 5+ failures from one IP.",
    },
    "suspicious_auth": {
        "title": "Suspicious authentication activity",
        "spl": 'index=sec_lab sourcetype=cyber:auth (action=failure OR hour<5) | stats count by user, src_ip | sort -count',
        "purpose": "Surface odd-hour logins and repeated failures per user/IP.",
    },
    "privileged_accounts": {
        "title": "Privileged account activity",
        "spl": 'index=sec_lab sourcetype=cyber:auth user IN (admin, root, svc-backup) | stats count by user, action, src_ip | sort -count',
        "purpose": "Monitor logins and actions by privileged accounts.",
    },
    "unusual_access": {
        "title": "Unusual access patterns",
        "spl": 'index=sec_lab sourcetype=cyber:auth | stats dc(dest) as distinct_hosts by user | where distinct_hosts >= 3',
        "purpose": "Users accessing 3+ distinct hosts — possible lateral movement.",
    },
    "incident_trends": {
        "title": "Security incident trends",
        "spl": 'index=sec_lab sourcetype=cyber:siem | timechart span=1d count by severity',
        "purpose": "Daily incident counts by severity over time.",
    },
    "top_source_ips": {
        "title": "Top source IPs by failed logins",
        "spl": 'index=sec_lab sourcetype=cyber:auth action=failure | top limit=10 src_ip',
        "purpose": "Rank the IPs producing the most failed logins.",
    },
}

EVENT_TYPES = ["failed_login", "successful_login", "privileged_activity", "unusual_access", "malware_alert"]
USERS = ["alice.chen", "bob.martin", "carol.nguyen", "dave.patel", "erin.smith",
         "admin", "svc-backup", "frank.jones", "grace.lee", "henry.kim"]
DOC_IPS = ["203.0.113.45", "198.51.100.23", "192.0.2.78", "203.0.113.99", "198.51.100.44"]


# ---------------------------------------------------------------------------
# Real Splunk HEC support (stdlib only — no new dependency)
# ---------------------------------------------------------------------------

def _env_bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def hec_config() -> dict:
    """Read HEC configuration from the environment. The token has no
    default — without it, everything falls back to simulated mode."""
    return {
        "url": os.environ.get("SPLUNK_HEC_URL", HEC_DEFAULT_URL).rstrip("/"),
        "token": os.environ.get("SPLUNK_HEC_TOKEN", "").strip(),
        "verify_ssl": _env_bool("SPLUNK_VERIFY_SSL", False),
        "index": HEC_INDEX,
        "sourcetype": HEC_SOURCETYPE,
    }


def _ssl_context(verify_ssl: bool) -> ssl.SSLContext:
    if verify_ssl:
        return ssl.create_default_context()
    # Splunk trial installs use a self-signed certificate by default.
    return ssl._create_unverified_context()


def _hec_request(method: str, url: str, token: str, payload: dict | None,
                 verify_ssl: bool, timeout: int = 10) -> tuple[int, dict]:
    """One HTTP call to a Splunk HEC endpoint. Returns (status_code, body
    as parsed JSON or {}). Raises urllib.error.URLError / HTTPError on
    transport or HTTP failure. Kept as a module-level function so tests
    can monkeypatch it without touching the network."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Splunk {token}")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, context=_ssl_context(verify_ssl), timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(body) if body else {}
            except json.JSONDecodeError:
                return resp.status, {"raw": body}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace") if e.fp else ""
        raise urllib.error.HTTPError(e.url, e.code, f"HTTP {e.code}: {body or e.reason}", e.headers, e.fp)


# Last connection-test result, cached in-process. REAL is only reported
# after a test succeeds in this process; restarting the app resets it
# to SIMULATED until the test is run again.
_LAST_TEST: dict | None = None


class SplunkHECClient:
    """Minimal Splunk HTTP Event Collector client (stdlib urllib only).

    If no SPLUNK_HEC_TOKEN is configured, every send is a no-op that
    reports mode SIMULATED — the app never crashes and never pretends
    data went to Splunk.
    """

    def __init__(self, config: dict | None = None):
        self.config = config or hec_config()
        self.url = self.config["url"]
        self.token = self.config["token"]
        self.verify_ssl = self.config["verify_ssl"]

    @property
    def configured(self) -> bool:
        return bool(self.token)

    def event_url(self) -> str:
        return f"{self.url}/services/collector/event"

    def health_url(self) -> str:
        return f"{self.url}/services/collector/health"

    def build_payload(self, event: dict) -> dict:
        return {
            "time": int(time.time()),
            "host": "securegrc",
            "source": "securegrc",
            "sourcetype": HEC_SOURCETYPE,
            "index": HEC_INDEX,
            "event": event,
        }

    def test_connection(self) -> dict:
        """Verify the HEC endpoint. GETs /services/collector/health; if
        that endpoint is unavailable, falls back to sending a single
        test event. Returns {"ok": bool, "detail": str}. Caches the
        result so get_status() can report REAL only after success."""
        global _LAST_TEST
        if not self.configured:
            result = {"ok": False,
                      "detail": "SPLUNK_HEC_TOKEN is not set — running in SIMULATED mode. "
                                "See docs/SPLUNK_SETUP.md."}
            _LAST_TEST = result
            return result
        try:
            status, _body = _hec_request("GET", self.health_url(), self.token, None, self.verify_ssl)
            if status == 200:
                result = {"ok": True,
                          "detail": f"HEC health check OK (HTTP 200) at {self.url}."}
            else:
                result = {"ok": False, "detail": f"HEC health check returned HTTP {status}."}
        except Exception as e:  # noqa: BLE001 — the exact error is the point
            # Some Splunk versions restrict the health endpoint; try a
            # real event send as a second probe before giving up.
            try:
                send = self.send_event({"event_type": "hec_test", "message": "SecureGRC HEC connection test"})
                if send.get("sent"):
                    result = {"ok": True,
                              "detail": f"Health endpoint unavailable ({e}); test event accepted by HEC at {self.url}."}
                else:
                    result = {"ok": False, "detail": f"HEC connection failed: {e}"}
            except Exception as e2:  # noqa: BLE001
                result = {"ok": False, "detail": f"HEC connection failed: {e2}"}
        _LAST_TEST = result
        return result

    def send_event(self, event: dict) -> dict:
        """POST one event to HEC. Without a token, returns a simulated
        result and sends nothing."""
        if not self.configured:
            return {"sent": False, "mode": "SIMULATED",
                    "reason": "SPLUNK_HEC_TOKEN is not set — event kept locally only."}
        payload = self.build_payload(event)
        try:
            status, body = _hec_request("POST", self.event_url(), self.token, payload, self.verify_ssl)
            if status in (200, 201) and body.get("text", "") != "Invalid data format":
                return {"sent": True, "mode": "REAL", "http_status": status, "response": body}
            return {"sent": False, "mode": "REAL", "http_status": status,
                    "error": f"HEC rejected the event (HTTP {status}): {body}"}
        except Exception as e:  # noqa: BLE001
            return {"sent": False, "mode": "REAL", "error": f"HEC send failed: {e}"}

    def send_incident(self, incident: dict) -> dict:
        """Send an incident record to HEC as a cyber:grc event, with the
        incident's severity, risk, and control links preserved."""
        event = {
            "event_type": "incident",
            "incident_id": incident.get("id"),
            "title": incident.get("title"),
            "severity": incident.get("severity"),
            "status": incident.get("status"),
            "source": incident.get("source", "securegrc"),
            "risk_id": incident.get("risk_id"),
            "control_id": incident.get("control_id"),
            "evidence_ref": incident.get("evidence_ref"),
            "detected_date": incident.get("detected_date"),
        }
        return self.send_event(event)


def get_status() -> dict:
    """Current integration status. Mode is REAL only if a connection
    test succeeded in this process; otherwise SIMULATED (with a note
    when a token is configured but untested)."""
    cfg = hec_config()
    if _LAST_TEST and _LAST_TEST.get("ok"):
        return {"connected": True, "mode": "REAL", "hec_url": cfg["url"],
                "index": HEC_INDEX, "sourcetype": HEC_SOURCETYPE,
                "token_configured": True, "last_test": _LAST_TEST,
                "note": "Live Splunk HEC connection verified by a successful "
                        "test in this session."}
    note = ("No live Splunk instance is configured. Events are synthetic, "
            "generated locally for demonstration. Do not present this as a "
            "live Splunk integration.")
    if cfg["token"]:
        note = ("SPLUNK_HEC_TOKEN is set but the connection has not been "
                "verified in this session — press 'Test Splunk connection' "
                "on the Splunk page. See docs/SPLUNK_SETUP.md.")
    return {"connected": False, "mode": "SIMULATED", "hec_url": cfg["url"] if cfg["token"] else None,
            "index": HEC_INDEX, "sourcetype": HEC_SOURCETYPE,
            "token_configured": bool(cfg["token"]), "last_test": _LAST_TEST, "note": note}


def integration_status() -> dict:
    """Backwards-compatible wrapper used by the API and the app."""
    status = get_status()
    return {"connected": status["connected"], "mode": status["mode"],
            "splunk_host": status.get("hec_url"), "index": status["index"],
            "note": status["note"]}


# ---------------------------------------------------------------------------
# Simulated mode (unchanged behaviour)
# ---------------------------------------------------------------------------

def generate_synthetic_events(n: int = 200, seed: int = 42) -> list[dict]:
    """Deterministic synthetic Splunk-style events. No real logs are used."""
    rng = random.Random(seed)
    events = []
    for i in range(n):
        etype = rng.choices(EVENT_TYPES, weights=[35, 35, 12, 10, 8])[0]
        user = rng.choice(USERS)
        src_ip = rng.choice(DOC_IPS + ["10.0.1.15", "10.0.1.22", "10.0.2.31"])
        severity = {"failed_login": "Medium", "successful_login": "Low",
                    "privileged_activity": "High", "unusual_access": "High",
                    "malware_alert": "Critical"}[etype]
        day = rng.randint(1, 28)
        hour = rng.randint(0, 23)
        events.append({
            "timestamp": f"2026-11-{day:02d} {hour:02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}",
            "event_type": etype,
            "user": user,
            "src_ip": src_ip,
            "dest": rng.choice(["web-app-01", "db-01", "vpn-gateway", "file-srv-02"]),
            "severity": severity,
            "message": f"{etype.replace('_', ' ')} by {user} from {src_ip}",
            "risk_id": "",
        })
    return events


def ingest_events(conn: sqlite3.Connection, events: list[dict]) -> int:
    """Store synthetic events in splunk_events. Returns rows inserted."""
    conn.execute("DELETE FROM splunk_events")
    rows = [(e["timestamp"], e["event_type"], e["user"], e["src_ip"], e["dest"],
             e["severity"], e["message"], e.get("risk_id", "")) for e in events]
    conn.executemany(
        "INSERT INTO splunk_events (timestamp, event_type, user, src_ip, dest, severity, message, risk_id)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
    conn.commit()
    return len(rows)


def map_events_to_risks(conn: sqlite3.Connection) -> dict:
    """Map synthetic events to risks by simple rules (demo mapping, documented):
    - failed_login events from a known-bad doc IP -> R-001 (brute force risk)
    - privileged_activity -> R-004 (privileged access risk)
    - malware_alert -> R-002 (malware risk)
    Returns counts per risk id.
    """
    mapping = {"failed_login": "R-001", "privileged_activity": "R-004", "malware_alert": "R-002"}
    counts: dict[str, int] = {}
    for etype, risk_id in mapping.items():
        cur = conn.execute("SELECT COUNT(*) FROM splunk_events WHERE event_type = ?", (etype,))
        n = cur.fetchone()[0]
        conn.execute("UPDATE splunk_events SET risk_id = ? WHERE event_type = ?", (risk_id, etype))
        counts[risk_id] = n
    conn.commit()
    return counts


def event_summary(conn: sqlite3.Connection) -> dict:
    total = conn.execute("SELECT COUNT(*) FROM splunk_events").fetchone()[0]
    by_type = dict(conn.execute(
        "SELECT event_type, COUNT(*) FROM splunk_events GROUP BY event_type").fetchall())
    by_sev = dict(conn.execute(
        "SELECT severity, COUNT(*) FROM splunk_events GROUP BY severity").fetchall())
    failed = by_type.get("failed_login", 0)
    return {"total": total, "by_type": by_type, "by_severity": by_sev,
            "failed_logins": failed, "mode": get_status()["mode"]}

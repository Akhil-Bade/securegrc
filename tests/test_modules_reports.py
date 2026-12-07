"""Tests for audit/vendor/policy modules, Splunk ingestion, and reports."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.database import connect, fetch_all
from src.reports import (REPORTS, build_report_text, export_pdf, risk_rows,
                         rows_to_csv)
from src.splunk import (SPL_LIBRARY, event_summary, generate_synthetic_events,
                        ingest_events, integration_status, map_events_to_risks)
from scripts.seed_data import seed


@pytest.fixture()
def conn(tmp_path):
    path = str(tmp_path / "test.db")
    seed(path, reset=True)
    c = connect(path)
    yield c
    c.close()


def test_audit_finding_creation(conn):
    conn.execute("INSERT INTO findings (id,audit_id,title,description,severity,owner,status,due_date,corrective_action)"
                 " VALUES ('F-999','AUD-001','Test finding','desc','High','Owner','Open','2027-01-01','Fix it')")
    conn.commit()
    f = fetch_all(conn, "findings", "id = ?", ("F-999",))
    assert len(f) == 1 and f[0]["severity"] == "High" and f[0]["status"] == "Open"


def test_audit_findings_linked_to_audits(conn):
    findings = fetch_all(conn, "findings")
    audit_ids = {a["id"] for a in fetch_all(conn, "audits")}
    assert all(f["audit_id"] in audit_ids for f in findings)
    assert sum(1 for f in findings if f["severity"] == "Critical") == 1


def test_vendor_assessment_fields(conn):
    vendors = fetch_all(conn, "vendors")
    for v in vendors:
        assert 0 <= v["risk_score"] <= 100
        assert 0 <= v["questionnaire_score"] <= 100
        assert v["approval_status"] in ("Approved", "Conditionally Approved", "Not Approved", "Pending")
    high = [v for v in vendors if v["inherent_risk"] == "Critical"]
    assert len(high) == 1 and high[0]["name"].startswith("CyberSec MSSP")


def test_policy_templates_marked_example(conn):
    policies = fetch_all(conn, "policies")
    assert len(policies) == 10
    assert all("EXAMPLE" in p["content"] for p in policies)
    assert all(0.0 <= p["acknowledgement_rate"] <= 1.0 for p in policies)


def test_splunk_not_connected():
    status = integration_status()
    assert status["connected"] is False
    assert status["mode"] == "SIMULATED"


def test_splunk_event_generation_deterministic():
    a = generate_synthetic_events(50, seed=42)
    b = generate_synthetic_events(50, seed=42)
    assert a == b
    assert len(a) == 50
    assert all(e["event_type"] in ("failed_login", "successful_login", "privileged_activity",
                                   "unusual_access", "malware_alert") for e in a)


def test_splunk_ingestion_counts(conn):
    events = generate_synthetic_events(30, seed=7)
    n = ingest_events(conn, events)
    assert n == 30
    assert event_summary(conn)["total"] == 30


def test_splunk_event_to_risk_mapping(conn):
    counts = map_events_to_risks(conn)
    assert "R-001" in counts and counts["R-001"] > 0
    rows = fetch_all(conn, "splunk_events", "event_type = ?", ("failed_login",))
    assert rows and all(r["risk_id"] == "R-001" for r in rows)


def test_spl_library_covers_required_searches():
    titles = " ".join(q["title"] for q in SPL_LIBRARY.values()).lower()
    for keyword in ["failed login", "privileged", "unusual", "incident trend"]:
        assert keyword in titles
    assert all("index=" in q["spl"] for q in SPL_LIBRARY.values())


def test_report_generation_all_eight(conn):
    assert len(REPORTS) == 8
    for report_id, _title in REPORTS:
        text = build_report_text(conn, report_id)
        assert len(text) > 100
        assert "synthetic" in text.lower()


def test_risk_register_csv_export(conn):
    rows = risk_rows(conn)
    csv_text = rows_to_csv(rows, ["id", "title", "residual_score"])
    assert csv_text.startswith("id,title,residual_score")
    assert "R-001" in csv_text
    assert len(csv_text.splitlines()) == len(rows) + 1


def test_pdf_export_produces_bytes(conn):
    text = build_report_text(conn, "executive_summary")
    pdf = export_pdf("Executive GRC Summary", text)
    assert isinstance(pdf, bytes) and len(pdf) > 500
    assert pdf[:4] == b"%PDF"


def test_remediation_tracking(conn):
    open_findings = [f for f in fetch_all(conn, "findings") if f["status"] in ("Open", "In Progress")]
    assert len(open_findings) == 8
    risks_open = [r for r in risk_rows(conn) if r["status"] in ("Open", "In Progress")]
    assert len(risks_open) > 0
    text = build_report_text(conn, "remediation_status")
    assert "Open audit findings: 8" in text

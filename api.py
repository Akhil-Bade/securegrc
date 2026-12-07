"""SecureGRC FastAPI layer — read-only API over the same SQLite database.

Run:  uvicorn api:app --reload --port 8000
Endpoints: GET /health, /dashboard, /risks, /controls, /incidents.
This is a small read-only API for the portfolio demo; it reuses the same
auth-free local demo assumptions as the Streamlit app — do not expose it
publicly without adding authentication.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi import FastAPI

from src.database import connect, fetch_all
from src.reports import risk_rows
from src.risk import overall_risk_score
from src.splunk import event_summary, get_status

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "securegrc.db")
app = FastAPI(title="SecureGRC API", version="0.1.0")


def _conn():
    return connect(DB)


@app.get("/health")
def health():
    # "REAL" only after a connection test succeeded in this process
    # (see src/splunk.py get_status); otherwise "SIMULATED".
    return {"status": "ok", "splunk": get_status()["mode"]}


@app.get("/dashboard")
def dashboard():
    conn = _conn()
    risks = risk_rows(conn)
    controls = fetch_all(conn, "controls")
    findings = fetch_all(conn, "findings")
    return {
        "overall_risk_score": overall_risk_score([dict(r) for r in risks]),
        "total_risks": len(risks),
        "open_risks": sum(1 for r in risks if r["status"] in ("Open", "In Progress")),
        "controls_implemented": sum(1 for c in controls if c["implementation_status"] == "Implemented"),
        "controls_total": len(controls),
        "open_findings": sum(1 for f in findings if f["status"] in ("Open", "In Progress")),
        "splunk_events": event_summary(conn)["total"],
    }


@app.get("/risks")
def risks():
    return risk_rows(_conn())


@app.get("/controls")
def controls():
    return fetch_all(_conn(), "controls")


@app.get("/incidents")
def incidents():
    return fetch_all(_conn(), "incidents")

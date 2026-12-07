"""Generate diagrams for SecureGRC from the real seeded database.

Outputs:
- docs/architecture.png — system architecture diagram (matplotlib)
- docs/screenshots/risks-by-severity.png — residual severity bar chart
- docs/screenshots/controls-by-framework.png — control implementation by framework
Run: python scripts/make_diagrams.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

from src.database import connect, fetch_all
from src.frameworks import framework_progress
from src.reports import risk_rows

ROOT = os.path.join(os.path.dirname(__file__), "..")
DOCS = os.path.join(ROOT, "docs")
SHOTS = os.path.join(DOCS, "screenshots")
os.makedirs(SHOTS, exist_ok=True)


def architecture():
    fig, ax = plt.subplots(figsize=(14, 8))
    ax.set_xlim(0, 14)
    ax.set_ylim(0, 8)
    ax.axis("off")
    ax.set_title("SecureGRC — System Architecture (lab deployment)", fontsize=14, weight="bold")

    def box(x, y, w, h, title, lines, color="#dceefb"):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.1",
                                    facecolor=color, edgecolor="#2f5597"))
        ax.text(x + w / 2, y + h - 0.35, title, ha="center", va="top", fontsize=10, weight="bold")
        ax.text(x + w / 2, y + h - 0.9, "\n".join(lines), ha="center", va="top", fontsize=8)

    def arrow(x1, y1, x2, y2):
        ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="->", mutation_scale=12, color="#2f5597"))

    box(0.3, 5.2, 3.0, 2.2, "Users (roles)", ["admin", "grc_analyst", "auditor", "read_only"], "#fff2cc")
    box(5.2, 5.2, 3.6, 2.2, "Streamlit UI — app.py", ["Dashboard, Risks, Frameworks", "Audits, Vendors, Policies", "Splunk (simulated), Reports"])
    box(10.2, 5.2, 3.5, 2.2, "FastAPI — api.py", ["GET /health, /dashboard", "/risks, /controls", "/incidents (read-only)"], "#e2efda")
    box(5.2, 2.2, 3.6, 2.2, "Python core — src/", ["risk.py scoring", "frameworks.py NIST/ISO/SOC 2", "splunk.py, reports.py, auth.py"])
    box(10.2, 2.2, 3.5, 2.2, "SQLite — data/securegrc.db", ["risks, controls, audits", "findings, vendors, policies", "incidents, splunk_events, users"], "#f2dcdb")
    box(0.3, 2.2, 3.0, 2.2, "Synthetic Splunk events", ["200 events, seed 42", "SIMULATED — not connected", "SPL library (6 queries)"], "#e2efda")
    box(0.3, 0.3, 13.4, 1.2, "Reports & exports", ["8 reports — Markdown / CSV / PDF (reportlab)  •  Audit log of user actions  •  PBKDF2 password hashing"], "#f5f5f5")
    arrow(3.3, 6.3, 5.2, 6.3)
    arrow(8.8, 6.3, 10.2, 6.3)
    arrow(7.0, 5.2, 7.0, 4.4)
    arrow(8.8, 3.3, 10.2, 3.3)
    arrow(3.3, 3.3, 5.2, 3.3)
    fig.tight_layout()
    fig.savefig(os.path.join(DOCS, "architecture.png"), dpi=150)
    plt.close(fig)
    print("wrote docs/architecture.png")


def charts():
    conn = connect(os.path.join(ROOT, "data", "securegrc.db"))
    risks = risk_rows(conn)
    sev_order = ["Critical", "High", "Medium", "Low"]
    counts = [sum(1 for r in risks if r["residual_severity"] == s) for s in sev_order]
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.bar(sev_order, counts, color=["#c0392b", "#e67e22", "#f1c40f", "#27ae60"])
    ax.set_title("Risks by residual severity (seeded database, 25 risks)")
    ax.set_ylabel("Number of risks")
    for i, c in enumerate(counts):
        ax.text(i, c + 0.3, str(c), ha="center")
    fig.tight_layout()
    fig.savefig(os.path.join(SHOTS, "risks-by-severity.png"), dpi=120)
    plt.close(fig)
    print("wrote docs/screenshots/risks-by-severity.png", counts)

    controls = fetch_all(conn, "controls")
    fws = ["NIST CSF 2.0", "ISO 27001:2022", "SOC 2"]
    labels = ["Implemented", "Partially Implemented", "Not Implemented", "Planned"]
    data = {}
    for fw in fws:
        p = framework_progress([c for c in controls if c["framework"] == fw])
        data[fw] = [p["implemented"], p["partial"], p["not_implemented"], p["planned"]]
    fig, ax = plt.subplots(figsize=(9, 5))
    x = range(len(fws))
    bottom = [0] * len(fws)
    colors = ["#27ae60", "#f1c40f", "#e67e22", "#95a5a6"]
    for j, lab in enumerate(labels):
        vals = [data[fw][j] for fw in fws]
        ax.bar(x, vals, bottom=bottom, label=lab, color=colors[j])
        bottom = [b + v for b, v in zip(bottom, vals)]
    ax.set_xticks(list(x))
    ax.set_xticklabels(fws)
    ax.set_title("Control implementation status by framework (seeded database)")
    ax.set_ylabel("Controls")
    ax.legend()
    fig.tight_layout()
    fig.savefig(os.path.join(SHOTS, "controls-by-framework.png"), dpi=120)
    plt.close(fig)
    print("wrote docs/screenshots/controls-by-framework.png", data)
    conn.close()


if __name__ == "__main__":
    architecture()
    charts()

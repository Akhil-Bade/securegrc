"""Report generation for SecureGRC (Module 10).

Every report is built from the live SQLite database — no hard-coded
figures. CSV export is always available. PDF export uses reportlab
(platypus) when installed; if reportlab is missing, export_pdf raises a
clear error and the caller falls back to Markdown export. HTML/Markdown
export is always available.
"""
from __future__ import annotations

import csv
import io
import sqlite3

from src.database import fetch_all
from src.frameworks import framework_progress, gap_controls
from src.risk import inherent_score, residual_score, severity_for_score

REPORTS = [
    ("executive_summary", "Executive GRC Summary"),
    ("risk_assessment", "Enterprise Risk Assessment Report"),
    ("nist_csf", "NIST CSF 2.0 Assessment Report"),
    ("iso27001_gap", "ISO 27001:2022 Gap Assessment Report"),
    ("soc2_readiness", "SOC 2 Readiness Report"),
    ("vendor_risk", "Vendor Risk Assessment Report"),
    ("internal_audit", "Internal Audit Report"),
    ("remediation_status", "Remediation Status Report"),
]


def rows_to_csv(rows: list[dict], fieldnames: list[str]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fieldnames)
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, "") for k in fieldnames})
    return buf.getvalue()


def risk_rows(conn: sqlite3.Connection) -> list[dict]:
    out = []
    for r in fetch_all(conn, "risks"):
        inh = inherent_score(int(r["likelihood"]), int(r["impact"]))
        res = residual_score(int(r["likelihood"]), int(r["impact"]), float(r["control_effectiveness"]))
        out.append({**r, "inherent_score": inh, "inherent_severity": severity_for_score(inh),
                    "residual_score": res, "residual_severity": severity_for_score(res)})
    return out


def build_report_text(conn: sqlite3.Connection, report_id: str) -> str:
    """Markdown text for a report, computed from the database."""
    risks = risk_rows(conn)
    controls = fetch_all(conn, "controls")
    findings = fetch_all(conn, "findings")
    vendors = fetch_all(conn, "vendors")
    incidents = fetch_all(conn, "incidents")
    lines = [f"# {dict(REPORTS)[report_id]}", "",
             "SecureGRC — synthetic lab data only. Not a real audit, certification, or assurance report.", ""]
    if report_id == "executive_summary":
        open_risks = [r for r in risks if r["status"] in ("Open", "In Progress")]
        crit = sum(1 for r in open_risks if r["residual_severity"] == "Critical")
        high = sum(1 for r in open_risks if r["residual_severity"] == "High")
        lines += [f"- Total risks: {len(risks)}; open: {len(open_risks)}",
                  f"- Open Critical (residual): {crit}; High: {high}",
                  f"- Controls: {len(controls)}; implemented: {sum(1 for c in controls if c['implementation_status'] == 'Implemented')}",
                  f"- Open audit findings: {sum(1 for f in findings if f['status'] in ('Open', 'In Progress'))}",
                  f"- Vendors: {len(vendors)}; approved: {sum(1 for v in vendors if v['approval_status'] == 'Approved')}",
                  f"- Incidents (simulated): {len(incidents)}; open: {sum(1 for i in incidents if i['status'] in ('Open', 'Investigating'))}"]
    elif report_id == "risk_assessment":
        for r in sorted(risks, key=lambda x: -x["residual_score"]):
            lines.append(f"- {r['id']} {r['title']} — inherent {r['inherent_score']} ({r['inherent_severity']}), "
                         f"residual {r['residual_score']} ({r['residual_severity']}), owner {r['owner']}, "
                         f"treatment {r['treatment']}, status {r['status']}, due {r['due_date']}")
    elif report_id in ("nist_csf", "iso27001_gap", "soc2_readiness"):
        fw = {"nist_csf": "NIST CSF 2.0", "iso27001_gap": "ISO 27001:2022", "soc2_readiness": "SOC 2"}[report_id]
        subset = [c for c in controls if c["framework"] == fw]
        prog = framework_progress(subset)
        lines.append(f"Framework: {fw} — {prog['total']} controls tracked, "
                     f"{prog['implemented']} implemented ({prog['pct_implemented']}%), "
                     f"average maturity {prog['avg_maturity']}/5.")
        if report_id == "soc2_readiness":
            lines.append("READINESS ASSESSMENT ONLY — this is not an independent SOC 2 examination and no SOC 2 report is claimed.")
        if report_id == "iso27001_gap":
            lines.append("This is a gap assessment against Annex A controls. It does not provide ISO 27001 certification.")
        lines.append("")
        lines.append("## Gaps (not Implemented)")
        for c in gap_controls(subset):
            lines.append(f"- {c['framework_ref']} {c['title']} — {c['implementation_status']}, owner {c['owner']}")
    elif report_id == "vendor_risk":
        for v in sorted(vendors, key=lambda x: -x["risk_score"]):
            lines.append(f"- {v['name']} ({v['service']}) — risk score {v['risk_score']}/100, "
                         f"inherent {v['inherent_risk']}, questionnaire {v['questionnaire_score']}/100, "
                         f"approval {v['approval_status']}")
    elif report_id == "internal_audit":
        for a in fetch_all(conn, "audits"):
            fa = [f for f in findings if f["audit_id"] == a["id"]]
            lines.append(f"## {a['id']} {a['title']} — {a['status']} ({a['start_date']} to {a['end_date']})")
            lines.append(f"Scope: {a['scope']}")
            for f in fa:
                lines.append(f"- {f['id']} [{f['severity']}] {f['title']} — {f['status']}, owner {f['owner']}, due {f['due_date']}")
    elif report_id == "remediation_status":
        open_f = [f for f in findings if f["status"] in ("Open", "In Progress")]
        lines.append(f"Open audit findings: {len(open_f)}")
        for f in open_f:
            lines.append(f"- {f['id']} [{f['severity']}] {f['title']} — CAP: {f['corrective_action']}, owner {f['owner']}, due {f['due_date']}")
        open_r = [r for r in risks if r["status"] in ("Open", "In Progress") and r["treatment"] == "Mitigate"]
        lines.append(f"Risks with open mitigation plans: {len(open_r)}")
        for r in open_r:
            lines.append(f"- {r['id']} {r['title']} — due {r['due_date']}, owner {r['owner']}")
    return "\n".join(lines)


def export_pdf(report_title: str, text: str) -> bytes:
    """Build a simple PDF with reportlab. Raises ImportError if unavailable."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
    from reportlab.lib.units import cm
    import re

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=2 * cm, bottomMargin=2 * cm)
    styles = getSampleStyleSheet()
    story = []
    for line in text.split("\n"):
        line = line.strip()
        if not line:
            story.append(Spacer(1, 6))
            continue
        if line.startswith("# "):
            story.append(Paragraph(re.sub(r"[<>]", "", line[2:]), styles["Heading1"]))
        elif line.startswith("## "):
            story.append(Paragraph(re.sub(r"[<>]", "", line[3:]), styles["Heading2"]))
        else:
            story.append(Paragraph(re.sub(r"[<>]", "", line), styles["Normal"]))
    doc.build(story)
    return buf.getvalue()

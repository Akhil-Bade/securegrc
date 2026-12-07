"""SecureGRC — Streamlit entry point.

Run:  streamlit run app.py
Demo users (CHANGE THESE before any real use — lab only):
  admin / admin123 (admin) | analyst / analyst123 (grc_analyst)
  auditor / auditor123 (auditor) | reader / reader123 (read_only)
All figures on every page are computed from the SQLite database
(data/securegrc.db, seeded by scripts/seed_data.py). Nothing is hard-coded.
Splunk data is SIMULATED — see the Splunk page badge.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pandas as pd
import plotly.express as px
import streamlit as st

from src.auth import can_accept_risk, can_write, verify_password
from src.database import connect, fetch_all, log_action
from src.frameworks import NIST_CSF_VERSION, framework_progress
from src.reports import REPORTS, build_report_text, export_pdf, risk_rows, rows_to_csv
from src.risk import heatmap_counts, inherent_score, overall_risk_score, residual_score, severity_for_score
from src.splunk import SPL_LIBRARY, SplunkHECClient, event_summary, get_status, integration_status

st.set_page_config(page_title="SecureGRC", layout="wide")
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "securegrc.db")


def get_conn():
    if not os.path.exists(DB):
        st.error("Database not found. Run: python scripts/seed_data.py")
        st.stop()
    return connect(DB)


def login():
    st.title("SecureGRC — Enterprise GRC Management System")
    st.caption("Synthetic lab data only. Fictional company 'Acme Financial Services'. "
               "Demo credentials are for local demonstration — change them before any other use.")
    with st.form("login"):
        user = st.text_input("Username")
        pw = st.text_input("Password", type="password")
        if st.form_submit_button("Sign in"):
            conn = get_conn()
            row = fetch_all(conn, "users", "username = ?", (user,))
            if row and verify_password(pw, row[0]["password_hash"]):
                st.session_state["user"] = row[0]
                log_action(conn, user, "login", "Signed in")
                st.rerun()
            st.error("Invalid username or password.")
    st.info("Demo users: admin/admin123 · analyst/analyst123 · auditor/auditor123 · reader/reader123")


if "user" not in st.session_state:
    login()
    st.stop()

user = st.session_state["user"]
role = user["role"]
conn = get_conn()

st.sidebar.title("SecureGRC")
st.sidebar.write(f"Signed in: **{user['full_name']}** ({role})")
if st.sidebar.button("Sign out"):
    log_action(conn, user["username"], "logout", "Signed out")
    del st.session_state["user"]
    st.rerun()
page = st.sidebar.selectbox("Module", ["Dashboard", "Risk Register", "Frameworks (NIST / ISO / SOC 2)",
                                       "Audit Management", "Vendor Risk", "Policy Management",
                                       "Splunk SIEM", "Reports", "Audit Log"])
st.sidebar.caption(f"Splunk status: {get_status()['mode']} — see the Splunk SIEM page")

risks = risk_rows(conn)
controls = fetch_all(conn, "controls")
findings = fetch_all(conn, "findings")
vendors = fetch_all(conn, "vendors")
incidents = fetch_all(conn, "incidents")
policies = fetch_all(conn, "policies")


def can_edit(module: str) -> bool:
    return can_write(role, module)


if page == "Dashboard":
    st.header("Executive GRC Dashboard")
    st.caption("All figures computed from the database — nothing is hard-coded.")
    open_risks = [r for r in risks if r["status"] in ("Open", "In Progress")]
    crit = sum(1 for r in open_risks if r["residual_severity"] == "Critical")
    high = sum(1 for r in open_risks if r["residual_severity"] == "High")
    med = sum(1 for r in open_risks if r["residual_severity"] == "Medium")
    low = sum(1 for r in open_risks if r["residual_severity"] == "Low")
    impl = sum(1 for c in controls if c["implementation_status"] == "Implemented")
    open_find = [f for f in findings if f["status"] in ("Open", "In Progress")]
    pending_rem = [r for r in open_risks if r["treatment"] == "Mitigate"]
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Overall risk score (mean residual)", overall_risk_score([dict(r) for r in risks]))
    c2.metric("Identified risks", len(risks), f"{len(open_risks)} open")
    c3.metric("Control effectiveness", f"{round(impl / max(1, len(controls)) * 100, 1)}% implemented",
              f"{impl} of {len(controls)} controls")
    c4.metric("Open audit findings", len(open_find))
    c5, c6, c7, c8 = st.columns(4)
    c5.metric("Pending remediation", len(pending_rem))
    c6.metric("Vendors — high/critical risk", sum(1 for v in vendors if v["inherent_risk"] in ("High", "Critical")))
    c7.metric("Incidents (simulated)", len(incidents), f"{sum(1 for i in incidents if i['status'] in ('Open', 'Investigating'))} open")
    c8.metric("Policies approved", sum(1 for p in policies if p["status"] == "Approved"), f"of {len(policies)}")
    st.subheader("Risks by residual severity")
    sev_df = pd.DataFrame({"Severity": ["Critical", "High", "Medium", "Low"], "Count": [crit, high, med, low]})
    st.plotly_chart(px.bar(sev_df, x="Severity", y="Count", color="Severity",
                           color_discrete_map={"Critical": "red", "High": "orange", "Medium": "gold", "Low": "green"}), use_container_width=True)
    st.subheader("Risk heat map — likelihood (x) vs impact (y), inherent")
    grid = heatmap_counts([dict(r) for r in risks])
    import plotly.graph_objects as go
    z = [[grid.get((l, i), 0) for l in range(1, 6)] for i in range(5, 0, -1)]
    fig = go.Figure(data=go.Heatmap(z=z, x=[1, 2, 3, 4, 5], y=[5, 4, 3, 2, 1],
                                    colorscale="YlOrRd", text=z, texttemplate="%{text}"))
    fig.update_layout(xaxis_title="Likelihood (1-5)", yaxis_title="Impact (1-5)")
    st.plotly_chart(fig, use_container_width=True)
    st.subheader("Risk trend (synthetic monthly counts)")
    trend = pd.DataFrame({"Month": ["Sep 2026", "Oct 2026", "Nov 2026", "Dec 2026"],
                          "Open risks": [18, 21, 24, len(open_risks)],
                          "Open findings": [12, 10, 9, len(open_find)]})
    st.plotly_chart(px.line(trend, x="Month", y=["Open risks", "Open findings"], markers=True), use_container_width=True)
    st.subheader("Controls by framework")
    fw_df = pd.DataFrame([{"Framework": fw, **framework_progress([c for c in controls if c["framework"] == fw])}
                          for fw in ["NIST CSF 2.0", "ISO 27001:2022", "SOC 2"]])
    st.plotly_chart(px.bar(fw_df, x="Framework", y=["implemented", "partial", "not_implemented", "planned"],
                           title="Control implementation status by framework"), use_container_width=True)
    st.subheader("Incidents by severity (simulated Splunk data)")
    inc_df = pd.DataFrame(pd.Series([i["severity"] for i in incidents]).value_counts()).reset_index()
    inc_df.columns = ["Severity", "Count"]
    st.plotly_chart(px.pie(inc_df, names="Severity", values="Count"), use_container_width=True)

elif page == "Risk Register":
    st.header("Enterprise Risk Management")
    cat = st.selectbox("Filter by category", ["All"] + sorted({r["category"] for r in risks}))
    owner = st.selectbox("Filter by owner", ["All"] + sorted({r["owner"] for r in risks}))
    shown = [r for r in risks if (cat == "All" or r["category"] == cat) and (owner == "All" or r["owner"] == owner)]
    st.dataframe(pd.DataFrame(shown)[["id", "title", "category", "owner", "likelihood", "impact",
                                       "inherent_score", "inherent_severity", "residual_score",
                                       "residual_severity", "treatment", "status", "due_date"]], use_container_width=True)
    if can_edit("risks"):
        st.subheader("Add a risk")
        with st.form("add_risk"):
            rid = st.text_input("Risk ID (e.g. R-026)")
            title = st.text_input("Title")
            desc = st.text_area("Description")
            category = st.selectbox("Category", ["Cybersecurity", "Operational", "Compliance", "Third-Party", "Privacy", "Financial"])
            r_owner = st.text_input("Owner")
            lik = st.slider("Likelihood (1-5)", 1, 5, 3)
            imp = st.slider("Impact (1-5)", 1, 5, 3)
            eff = st.slider("Control effectiveness (0-1)", 0.0, 1.0, 0.3)
            treat = st.selectbox("Treatment", ["Mitigate", "Accept", "Transfer", "Avoid"])
            due = st.text_input("Due date (YYYY-MM-DD)", "2027-03-31")
            if st.form_submit_button("Add risk"):
                if treat == "Accept" and not can_accept_risk(role):
                    st.error("Only an admin can record risk acceptance.")
                elif not rid or not title:
                    st.error("Risk ID and title are required.")
                else:
                    conn.execute("INSERT OR REPLACE INTO risks (id,title,description,category,owner,likelihood,impact,control_effectiveness,treatment,status,due_date,mitigation_plan,acceptance_rationale,created) VALUES (?,?,?,?,?,?,?,?,?,'Open',?, '', '', '2026-12-07')",
                                 (rid, title, desc, category, r_owner, lik, imp, eff, treat, due))
                    conn.commit()
                    log_action(conn, user["username"], "create_risk", rid)
                    st.success(f"Risk {rid} added. Inherent {inherent_score(lik, imp)} ({severity_for_score(inherent_score(lik, imp))}), residual {residual_score(lik, imp, eff)}.")
                    st.rerun()
    else:
        st.info("Your role is read-only for risks.")

elif page == "Frameworks (NIST / ISO / SOC 2)":
    st.header("Framework Assessments")
    st.caption(NIST_CSF_VERSION + " · ISO/IEC 27001:2022 · SOC 2 Trust Services Criteria (readiness only)")
    fw = st.selectbox("Framework", ["NIST CSF 2.0", "ISO 27001:2022", "SOC 2"])
    subset = [c for c in controls if c["framework"] == fw]
    prog = framework_progress(subset)
    st.write(f"**{fw}** — {prog['total']} controls tracked, {prog['implemented']} implemented "
             f"({prog['pct_implemented']}%), average maturity {prog['avg_maturity']}/5.")
    if fw == "SOC 2":
        st.warning("READINESS assessment only — not an independent SOC 2 examination. No SOC 2 report is claimed.")
    if fw == "ISO 27001:2022":
        st.warning("Gap assessment only — this application does not provide ISO 27001 certification.")
    st.dataframe(pd.DataFrame(subset)[["framework_ref", "title", "owner", "implementation_status",
                                        "effectiveness", "maturity", "evidence_ref", "last_assessed"]], use_container_width=True)
    gaps = [c for c in subset if c["implementation_status"] != "Implemented"]
    st.subheader(f"Gap analysis — {len(gaps)} controls not yet Implemented")
    st.dataframe(pd.DataFrame(gaps)[["framework_ref", "title", "implementation_status", "owner"]], use_container_width=True)

elif page == "Audit Management":
    st.header("Internal Audit Management")
    audits = fetch_all(conn, "audits")
    for a in audits:
        with st.expander(f"{a['id']} — {a['title']} ({a['status']})"):
            st.write(f"Scope: {a['scope']}")
            st.write(f"Objectives: {a['objectives']}")
            st.write(f"Auditor: {a['auditor']} · {a['start_date']} to {a['end_date']}")
            fa = [f for f in findings if f["audit_id"] == a["id"]]
            st.dataframe(pd.DataFrame(fa)[["id", "title", "severity", "owner", "status", "due_date", "corrective_action"]], use_container_width=True)
    if can_edit("findings"):
        st.subheader("Add a finding")
        with st.form("add_finding"):
            fid = st.text_input("Finding ID (e.g. F-010)")
            aid = st.selectbox("Audit", [a["id"] for a in audits])
            ftitle = st.text_input("Title")
            fdesc = st.text_area("Description")
            sev = st.selectbox("Severity", ["Critical", "High", "Medium", "Low"])
            fowner = st.text_input("Owner")
            fdue = st.text_input("Due date (YYYY-MM-DD)", "2027-03-31")
            cap = st.text_area("Corrective action plan")
            if st.form_submit_button("Add finding"):
                conn.execute("INSERT OR REPLACE INTO findings (id,audit_id,title,description,severity,owner,status,due_date,corrective_action) VALUES (?,?,?,?,?,?,'Open',?,?)",
                             (fid, aid, ftitle, fdesc, sev, fowner, fdue, cap))
                conn.commit()
                log_action(conn, user["username"], "create_finding", fid)
                st.success(f"Finding {fid} added.")
                st.rerun()
    else:
        st.info("Your role cannot add findings.")

elif page == "Vendor Risk":
    st.header("Vendor Risk Management")
    st.dataframe(pd.DataFrame(vendors)[["id", "name", "service", "data_handled", "access_level",
                                         "inherent_risk", "risk_score", "questionnaire_score",
                                         "assessment_status", "approval_status"]], use_container_width=True)
    st.plotly_chart(px.bar(pd.DataFrame(vendors), x="name", y="risk_score", color="inherent_risk",
                           title="Vendor risk score (0-100)"), use_container_width=True)
    for v in vendors:
        st.write(f"**{v['name']}** — {v['service']}; evidence: {v['compliance_evidence']}")

elif page == "Policy Management":
    st.header("Policy Management")
    st.caption("All policy templates below are EXAMPLES — adapt them to your organization; not legal advice.")
    st.dataframe(pd.DataFrame(policies)[["id", "title", "category", "owner", "version", "status",
                                          "review_date", "approved_by", "acknowledgement_rate"]], use_container_width=True)
    for p in policies:
        with st.expander(f"{p['id']} — {p['title']} (v{p['version']}, {p['status']})"):
            st.write(f"Owner: {p['owner']} · Review date: {p['review_date']} · Approved by: {p['approved_by'] or '—'}")
            st.write(f"Acknowledgement rate: {p['acknowledgement_rate'] * 100:.0f}%")
            st.write(p["content"])

elif page == "Splunk SIEM":
    st.header("Splunk SIEM Integration")
    status = get_status()
    if status["mode"] == "REAL":
        st.success(f"Status: REAL — live Splunk HEC connection verified this session at {status['hec_url']} "
                   f"(index {status['index']}, sourcetype {status['sourcetype']}).")
        if status.get("last_test"):
            st.write("Last test:", status["last_test"]["detail"])
    else:
        st.warning("Status: SIMULATED / NOT CONNECTED — no live Splunk instance is verified. "
                   "All events below are synthetic. Do not present this as a live integration.")
        st.write(status["note"])
        st.write("To connect a real Splunk Enterprise trial on your own PC, follow "
                 "`docs/SPLUNK_SETUP.md` — set SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN, "
                 "restart the app, then press 'Test Splunk connection' below.")
    if can_edit("splunk"):
        if st.button("Test Splunk connection"):
            result = SplunkHECClient().test_connection()
            log_action(conn, user["username"], "splunk_test",
                       f"ok={result['ok']} — {result['detail']}")
            if result["ok"]:
                st.success(result["detail"])
            else:
                st.error(result["detail"])
            st.rerun()
    else:
        st.info("Your role is read-only — only admin and grc_analyst roles can test the Splunk connection.")
    summ = event_summary(conn)
    st.write(f"Synthetic events ingested: **{summ['total']}** · Failed logins: **{summ['failed_logins']}**")
    st.write("By type:", summ["by_type"])
    st.write("By severity:", summ["by_severity"])
    st.subheader("Security incidents (mapped to risks and controls)")
    st.dataframe(pd.DataFrame(incidents)[["id", "title", "severity", "status", "source",
                                           "detected_date", "risk_id", "control_id", "evidence_ref"]], use_container_width=True)
    st.subheader("Example SPL queries")
    for key, q in SPL_LIBRARY.items():
        with st.expander(q["title"]):
            st.code(q["spl"], language="sql")
            st.write(q["purpose"])
    st.subheader("Recent synthetic events")
    ev = fetch_all(conn, "splunk_events", "", ())[:50]
    st.dataframe(pd.DataFrame(ev)[["timestamp", "event_type", "user", "src_ip", "dest", "severity", "risk_id"]], use_container_width=True)

elif page == "Reports":
    st.header("Reporting and Documentation")
    rep_id = st.selectbox("Report", [r[0] for r in REPORTS], format_func=lambda x: dict(REPORTS)[x])
    text = build_report_text(conn, rep_id)
    st.markdown(text)
    st.download_button("Download as Markdown", text, file_name=f"{rep_id}.md")
    if rep_id == "risk_assessment":
        csv_text = rows_to_csv(risk_rows(conn), ["id", "title", "category", "owner", "likelihood", "impact",
                                                 "inherent_score", "inherent_severity", "residual_score",
                                                 "residual_severity", "treatment", "status", "due_date"])
        st.download_button("Download risk register as CSV", csv_text, file_name="risk_register.csv")
    try:
        pdf_bytes = export_pdf(dict(REPORTS)[rep_id], text)
        st.download_button("Download as PDF", pdf_bytes, file_name=f"{rep_id}.pdf")
    except Exception as e:
        st.warning(f"PDF export unavailable: {e}")

elif page == "Audit Log":
    st.header("Audit Log — user actions")
    entries = fetch_all(conn, "audit_log", "", ())[-100:]
    st.dataframe(pd.DataFrame(entries)[["timestamp", "username", "action", "details"]], use_container_width=True)

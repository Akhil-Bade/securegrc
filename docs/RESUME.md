# Resume — SecureGRC: Enterprise Governance, Risk & Compliance Management System

> **Scope label — read this first.** This is a **simulated laboratory
> project, built with synthetic data only**. The fictional company is "Acme
> Financial Services" (invented). No real audit, certification, or
> compliance result is represented. The Splunk integration is simulated, not
> live. Every number below comes from the verified run documented in
> `docs/TEST_RESULTS.md` (Dec 7, 2026). No accuracy, business impact, or
> certification is claimed, because none was measured or obtained.

- **Project:** SecureGRC — Enterprise Governance, Risk & Compliance Management System
- **Repository:** https://github.com/Akhil-DSec/securegrc
- **Stack:** Python 3.12, Streamlit 1.68, FastAPI, SQLite, pandas, Plotly, reportlab, pytest
- **Status:** Working lab system — code, tests, docs, and charts verified Dec 7, 2026

## Resume bullets (6)

1. **Built a working enterprise-style GRC platform in Python** (Streamlit UI + FastAPI read-only API + SQLite) with 10 modules — executive dashboard, risk management, NIST CSF 2.0, ISO 27001:2022, SOC 2 readiness, audit management, vendor risk, policy management, Splunk SIEM integration, and reporting — on a synthetic dataset for a fictional company.
2. **Implemented a configurable risk engine** (`src/risk.py`): likelihood × impact (1–5) scoring, inherent vs residual risk after control effectiveness, severity bands, treatments (Mitigate/Accept/Transfer/Avoid), and a 5×5 Plotly heat map — all dashboard figures computed from the database, never hard-coded; seeded data gives an overall risk score of 6.08 across 25 risks.
3. **Mapped three frameworks in one control model**: NIST CSF 2.0 (6 Functions, 22 Categories, 43 Subcategories), ISO/IEC 27001:2022 Annex A (all 93 controls listed; 20 tracked), and SOC 2 Trust Services Criteria (5 categories) — with implementation status, maturity 1–5, evidence references, and gap analysis; SOC 2 is labelled readiness only, never an examination.
4. **Built audit, vendor, and policy workflows**: 3 audits with 9 severity-ranked findings and corrective action plans, 8 vendors scored 0–100 with questionnaire results and approval status, and 10 policy templates (marked EXAMPLES) with owners, versions, review dates, and acknowledgement rates.
5. **Implemented authentication and authorization**: PBKDF2-HMAC-SHA256 password hashing (200k iterations), four roles (admin, grc_analyst, auditor, read_only) with per-module write permissions, admin-only risk acceptance, and an audit log of user actions; the read_only role is blocked from all writes.
6. **Integrated Splunk honestly — simulated by default, real HEC mode built**: 200 deterministic synthetic events (seed 42) ingested into SQLite, mapped to risks and controls, with a 6-query SPL library and a status page that says SIMULATED / NOT CONNECTED. Also implemented a real Splunk HEC client (`SplunkHECClient`, env `SPLUNK_HEC_URL` / `SPLUNK_HEC_TOKEN`, sourcetype `cyber:grc`, index `sec_lab`) with a connection-test button and 12 mocked-HTTP tests — but it has not been tested against a live Splunk, and the mode only reports REAL after a successful test; no live connection is claimed.

## Technologies

Python 3.12, Streamlit, FastAPI, SQLite, pandas, Plotly, reportlab, pytest, matplotlib, PBKDF2-HMAC-SHA256, NIST CSF 2.0, ISO/IEC 27001:2022 Annex A, SOC 2 Trust Services Criteria, CVSS-style severity thinking, SPL.

## Security concepts demonstrated

Risk assessment (likelihood/impact, inherent/residual, heat maps, treatment); framework mapping and gap analysis; control maturity and effectiveness; audit findings and CAPs; third-party risk scoring; policy lifecycle; SIEM event-to-risk mapping; RBAC and password hashing; audit logging; report generation (Markdown/CSV/PDF).

## Actual testing and validation

- pytest: **45 passed, 0 failed in 4.10s** — risk scoring boundaries, residual < inherent, framework data integrity (6 NIST Functions, 22 Categories, 93 Annex A controls, 5 SOC 2 categories), seed counts, password hashing, RBAC matrix, finding creation, vendor scoring, Splunk simulation and HEC client (mocked HTTP), all 8 reports, CSV and PDF export.
- Streamlit smoke test: **HTTP 200** on localhost:8501.
- FastAPI smoke test: `/health` returns `{"status":"ok","splunk":"SIMULATED"}` with no token set (REAL only after a successful HEC test); `/dashboard` returns live figures (overall risk score 6.08, 25 risks, 8 open findings).
- Seeded database: 25 risks, 83 controls, 3 audits, 9 findings, 8 vendors, 10 policies, 12 incidents, 200 Splunk events, 4 demo users.

## What NOT to say in an interview

- Do not say this is ISO 27001 certified or SOC 2 compliant — it is a gap/readiness assessment tool on synthetic data.
- Do not say Splunk is integrated live — it is simulated, and the app says so.
- Do not quote a risk-reduction or accuracy number — none was measured.
- Do not present the fictional company as a real employer or client.

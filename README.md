# SecureGRC — Enterprise Governance, Risk & Compliance Management System

A working, enterprise-style GRC platform built in Python: risk management, NIST CSF 2.0, ISO 27001:2022, SOC 2 readiness, audit management, vendor risk, policy management, Splunk SIEM integration (simulated), and reporting — with authentication, role-based access, audit logging, and 33 passing pytest tests.

> **Scope label — read this first.** This is a **simulated laboratory project with synthetic data only**. The fictional company is "Acme Financial Services" (invented). No real company, person, system, audit, or certification is represented. The Splunk integration is **SIMULATED / NOT CONNECTED** — no live Splunk instance exists here and none is claimed. This application does **not** provide ISO 27001 certification or a SOC 2 examination; it tracks readiness and gap assessments only. No accuracy, business-impact, or compliance-certification numbers are claimed, because none were measured.

## Quick start

```bash
git clone https://github.com/Akhil-Bade/securegrc.git
cd securegrc
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python scripts/seed_data.py --reset
streamlit run app.py
```

Open http://localhost:8501 and sign in with a demo account:

| Username | Password | Role |
|---|---|---|
| admin | admin123 | admin (full access, incl. risk acceptance) |
| analyst | analyst123 | grc_analyst (risks, controls, vendors, policies) |
| auditor | auditor123 | auditor (audits and findings) |
| reader | reader123 | read_only (no writes) |

**These are DEMO credentials for a local lab only. Change them before any other use.** Passwords are stored as PBKDF2-HMAC-SHA256 hashes, never plaintext.

Optional API: `uvicorn api:app --port 8000` — read-only endpoints `/health`, `/dashboard`, `/risks`, `/controls`, `/incidents`.

## What is inside

| Module | What it does |
|---|---|
| 1. Executive Dashboard | Overall risk score, risk counts by severity, control effectiveness, compliance progress, open findings, pending remediation, vendor risk, incident stats, risk trend, 5×5 heat map — all computed from SQLite |
| 2. Risk Management | 25-risk register, likelihood × impact (1–5) scoring, inherent vs residual risk, treatments (Mitigate/Accept/Transfer/Avoid), owners, deadlines, heat map |
| 3. NIST CSF 2.0 | All 6 Functions, 22 Categories, representative Subcategories; implementation status, maturity, gaps |
| 4. ISO 27001:2022 | All 93 Annex A controls listed (A.5/A.6/A.7/A.8); 20 tracked in the lab with applicability and SoA evidence |
| 5. SOC 2 | Trust Services Criteria — Security, Availability, Processing Integrity, Confidentiality, Privacy — **readiness only**, not an examination |
| 6. Audit Management | 3 audits, 9 findings with severity, corrective action plans, owners, status |
| 7. Vendor Risk | 8 vendors with questionnaire scores, risk scores (0–100), approval status |
| 8. Policy Management | 10 policy templates, clearly marked EXAMPLES, with owners, review dates, versions, acknowledgement rates |
| 9. Splunk SIEM | 200 synthetic events, 12 incidents mapped to risks/controls, 6 SPL queries, status page showing SIMULATED |
| 10. Reporting | 8 reports — Markdown, CSV, and PDF (reportlab) export |

## Verified results (Dec 7, 2026)

- pytest: **33 passed in 4.38s**
- Streamlit smoke test: **HTTP 200** on localhost:8501
- FastAPI: `/health` and `/dashboard` return live data (overall risk score 6.08)
- Seeded database: 25 risks, 83 controls, 3 audits, 9 findings, 8 vendors, 10 policies, 12 incidents, 200 Splunk events
- Dashboard figures (seeded DB): overall risk score **6.08**; open risks 23 — residual Critical 0, High 2, Medium 15, Low 6; controls implemented 25/83 (30.1%); open audit findings 8; pending remediation 21; vendors high/critical risk 3; incidents 12 (5 open); policies approved 7/10

Full detail: `docs/TEST_RESULTS.md`.

## Project structure

```
app.py                  Streamlit UI (login, RBAC, 9 module pages)
api.py                  FastAPI read-only API
src/                    models, database, risk, frameworks, auth, splunk, reports
scripts/seed_data.py    Synthetic dataset generator (seed 42)
scripts/make_diagrams.py Architecture diagram + charts from real data
tests/                  33 pytest tests
data/                   securegrc.db (generated, git-ignored)
docs/                   Architecture, installation, technical, test results,
                        limitations, future, ownership, interview prep, resume, LinkedIn
```

## Known limitations

See `docs/LIMITATIONS.md`. Headlines: Splunk is simulated, not live; PDF export needs reportlab; PostgreSQL is documented, not tested; no real Streamlit dashboard screenshot exists yet (headless VM) — take one on your own machine.

## License

MIT — see `LICENSE`.

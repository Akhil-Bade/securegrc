# Architecture — SecureGRC

![Architecture diagram](architecture.png)

## Overview

SecureGRC is a single-machine lab application. Three entry points share one
SQLite database and one Python core:

```
Users (4 roles)
   |  login (PBKDF2 hashed passwords, session in Streamlit)
   v
Streamlit UI (app.py) --------+
   |                           |
   v                           v
Python core (src/) -----> SQLite (data/securegrc.db)
   |   risk.py · frameworks.py · auth.py · splunk.py · reports.py
   v
FastAPI (api.py) — read-only GET endpoints
```

## Components

| Component | File | Responsibility |
|---|---|---|
| UI | `app.py` | Login, role-based page access, 9 module pages, Plotly charts, downloads |
| API | `api.py` | Read-only FastAPI: `/health`, `/dashboard`, `/risks`, `/controls`, `/incidents` |
| Models | `src/models.py` | Dataclasses: Risk, Control, Audit, Finding, Vendor, Policy, Incident, SplunkEvent, User |
| Persistence | `src/database.py` | SQLite schema (10 tables), connect/init, CRUD helpers, audit logging |
| Risk engine | `src/risk.py` | Configurable 1–5 likelihood × impact, inherent/residual, severity bands, heat map grid, overall score |
| Frameworks | `src/frameworks.py` | NIST CSF 2.0 (6 Functions, 22 Categories, representative Subcategories), ISO 27001:2022 Annex A (all 93 controls), SOC 2 TSC, progress/gap helpers |
| Auth | `src/auth.py` | PBKDF2-HMAC-SHA256 hashing, role → module write permissions, admin-only risk acceptance |
| Splunk | `src/splunk.py` | Synthetic event generator (seed 42), ingestion, event→risk mapping, 6-query SPL library, status SIMULATED |
| Reports | `src/reports.py` | 8 reports from live DB data; Markdown, CSV, PDF via reportlab |
| Seed | `scripts/seed_data.py` | Deterministic synthetic dataset: 25 risks, 83 controls, 3 audits, 9 findings, 8 vendors, 10 policies, 12 incidents, 200 events, 4 users |

## Database schema

- `risks(id, title, description, category, owner, likelihood 1-5, impact 1-5, control_effectiveness, treatment, status, due_date, mitigation_plan, acceptance_rationale, created)`
- `controls(id, title, description, owner, framework, framework_ref, implementation_status, effectiveness, evidence_ref, maturity, last_assessed)`
- `audits(id, title, scope, objectives, auditor, start_date, end_date, status)`
- `findings(id, audit_id FK, title, description, severity, owner, status, due_date, corrective_action)`
- `vendors(id, name, service, data_handled, access_level, inherent_risk, risk_score, assessment_status, approval_status, compliance_evidence, questionnaire_score)`
- `policies(id, title, category, owner, version, status, review_date, approved_by, acknowledgement_rate, content)`
- `incidents(id, title, description, severity, status, source, detected_date, risk_id, control_id, evidence_ref)`
- `splunk_events(id, timestamp, event_type, user, src_ip, dest, severity, message, risk_id)`
- `users(username PK, password_hash, role, full_name)`
- `audit_log(id, timestamp, username, action, details)`

## Security design

- Passwords: PBKDF2-HMAC-SHA256, 200,000 iterations, random 16-byte salt per user; verified with `hmac.compare_digest`.
- RBAC: `WRITE_PERMISSIONS` maps each role to writable modules; read_only writes nothing; only admin records risk acceptance.
- Audit logging: logins, logouts, risk/finding creation are written to `audit_log` with UTC timestamps.
- Input validation: likelihood/impact range-checked (1–5), control effectiveness 0.0–1.0, password minimum 8 characters; SQL uses parameterized queries throughout (no string-built SQL with user input).
- Secrets: none. Demo credentials are documented as lab-only.

## PostgreSQL support

The SQL uses standard syntax with `?` placeholders and `AUTOINCREMENT` only
in `splunk_events`/`audit_log`. To move to PostgreSQL: replace the connection
with psycopg, change `?` to `%s`, replace `AUTOINCREMENT` with `SERIAL`, and
set the database path via environment variable. This migration was **not
tested** — see `docs/LIMITATIONS.md`.

## Data flow — dashboard

1. `scripts/seed_data.py` writes the synthetic dataset into SQLite.
2. `app.py` reads tables on every page load (`fetch_all`), computes figures
   with `src/risk.py` and `src/frameworks.py` (no hard-coded numbers).
3. Plotly renders severity bars, the 5×5 heat map, framework progress, and
   incident charts from those computed figures.

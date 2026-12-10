# Development Log — SecureGRC

## Dec 7, 2026 — Build (single session)

- Scaffolded project: `app.py`, `api.py`, `src/` (models, database, risk,
  frameworks, auth, splunk, reports), `scripts/`, `tests/`, `docs/`.
- Created venv and installed Streamlit 1.68, FastAPI 0.165.2, pandas 3.1.2,
  Plotly 7.2, reportlab 5.1.3, pytest 9.2, matplotlib 3.11.2.
- Wrote framework data: NIST CSF 2.0 (6 Functions, 22 Categories, 43
  representative Subcategories), ISO 27001:2022 Annex A (all 93 controls),
  SOC 2 TSC (representative criteria, 5 categories).
- Wrote seed data: 25 risks, 83 controls, 3 audits, 9 findings, 8 vendors,
  10 policies, 12 incidents, 200 synthetic Splunk events (seed 42), 4 demo users.
- First pytest run: **33 passed in 4.38s** — no failures on first run.
- Streamlit smoke test: HTTP 200 on localhost:8501.
- FastAPI smoke test: `/health` and `/dashboard` returned live data.
- Diagrams generated from the real seeded database (architecture + 2 charts).
- One design note recorded during build: the seed produced 83 controls
  rather than the ~40 planned, because all 43 NIST subcategories were
  included. Kept — more coverage is better, and the test asserts ≥40.
- Docs written: README, INSTALLATION, ARCHITECTURE, TECHNICAL, TEST_CASES,
  TEST_RESULTS, LIMITATIONS, FUTURE, OWNERSHIP, INTERVIEW_PREP (40 Q&A),
  RESUME (6 bullets), LINKEDIN.
- Git: local repo, author Akhil Reddy Bade. No push (parent handles GitHub).

## Decisions

- SQLite first, PostgreSQL documented-not-tested (see LIMITATIONS.md).
- Splunk simulated by design: no Splunk available; status is SIMULATED in
  code, UI, API, and docs.
- Risk acceptance gated to admin only — a governance decision, enforced in
  code (`can_accept_risk`) and in the UI.
- Demo credentials are weak and documented as lab-only; passwords are
  hashed, never stored in plaintext.

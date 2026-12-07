# Technical Documentation — SecureGRC

## Risk scoring model

Configurable in `src/risk.py` `RISK_CONFIG`:

- Likelihood 1–5 × Impact 1–5 = inherent score (1–25).
- Severity bands: 1–4 Low, 5–9 Medium, 10–16 High, 17–25 Critical.
- Residual = round(inherent × (1 − control_effectiveness)), floored at 1.
  `control_effectiveness` is 0.0 (no controls) to 1.0 (fully effective).
- Overall risk score = mean residual score across open risks.

Example: brute-force risk R-001, likelihood 4, impact 5 → inherent 20
(Critical); control effectiveness 0.5 → residual 10 (High).

## Frameworks

- **NIST CSF 2.0** (NIST-CSWP-29, Feb 2024): Functions Govern, Identify,
  Protect, Detect, Respond, Recover; 22 Categories (all listed in
  `src/frameworks.py`); representative Subcategories (43 in the lab dataset).
- **ISO/IEC 27001:2022 Annex A**: all 93 controls listed (A.5: 37, A.6: 8,
  A.7: 14, A.8: 34). The lab tracks 20 of them in the controls table; the
  full list is in `src/frameworks.py` `ISO_ANNEX_A`. Statement of
  Applicability is represented by the `evidence_ref` and applicability
  implied by implementation status; a formal SoA document is a future item.
- **SOC 2 Trust Services Criteria**: Security (Common Criteria CC1–CC9),
  Availability (A1), Processing Integrity (PI1), Confidentiality (C1),
  Privacy (P1–P8). Representative criteria tracked. This is a readiness
  assessment, not an examination.

## Control assessment

Each control has: framework + reference, owner, implementation status
(Implemented / Partially Implemented / Not Implemented / Planned),
effectiveness (Effective / Partially Effective / Ineffective / Not
Assessed), maturity 1–5 (Initial → Optimized), evidence reference, and last
assessed date. `framework_progress()` computes implemented counts,
percentage, and average maturity; `gap_controls()` returns everything not
Implemented for remediation.

## Splunk integration (simulated)

- Status: `SIMULATED / NOT CONNECTED`. No Splunk host, token, or index is
  configured. `src/splunk.py` `integration_status()` returns this explicitly.
- Events: 200 synthetic events generated with seed 42 (`generate_synthetic_events`),
  stored in `splunk_events`, mapped to risks by documented rules
  (failed_login → R-001, privileged_activity → R-004, malware_alert → R-002).
- SPL library: 6 queries (failed logins, suspicious auth, privileged
  accounts, unusual access, incident trends, top source IPs) written for
  `index=sec_lab` — ready to run in a real Splunk trial; never run here.
- To connect a real Splunk: configure HEC or the Splunk REST API / SDK,
  replace `ingest_events()` with a real search, and only then change the
  status — see `docs/FUTURE.md`.

## Reports

`src/reports.py` builds 8 reports from live DB data as Markdown text:
executive summary, risk assessment, NIST CSF, ISO 27001 gap, SOC 2
readiness, vendor risk, internal audit, remediation status. CSV export via
`rows_to_csv()`; PDF via reportlab platypus (`export_pdf()`), verified to
produce a valid `%PDF` file in tests.

## Authentication and authorization

See `src/auth.py`. PBKDF2-HMAC-SHA256, 200k iterations, per-user salt.
Roles: admin (all modules + risk acceptance), grc_analyst (risks, controls,
vendors, policies, incidents, frameworks), auditor (audits, findings),
read_only (none). The UI hides write forms when `can_write()` is False;
`can_accept_risk()` gates the Accept treatment to admin.

## Testing

33 pytest tests in `tests/`: risk scoring boundaries, residual < inherent,
framework data integrity (6 NIST functions, 22 categories, 93 Annex A
controls, 5 SOC 2 categories), seed counts, password hashing, RBAC,
audit finding creation, vendor fields, policy EXAMPLE marking, Splunk
simulation status and deterministic generation, event→risk mapping, SPL
library coverage, all 8 reports, CSV export, PDF export, remediation
tracking. Full list: `docs/TEST_CASES.md`. Results: `docs/TEST_RESULTS.md`.

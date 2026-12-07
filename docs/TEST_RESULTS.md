# Test Results — SecureGRC

Verified Dec 7, 2026, in this VM (Python 3.12.3, project venv).
All results below are real outputs from commands run here. Nothing is
fabricated. The fictional company is "Acme Financial Services" (invented);
all data is synthetic.

## pytest — 33 passed, 0 failed

Command: `.venv/bin/python -m pytest -q`

```
.................................                                        [100%]
33 passed in 4.38s
```

Breakdown: `tests/test_risk.py` 9, `tests/test_frameworks_auth.py` 11,
`tests/test_modules_reports.py` 13. Full case list: `docs/TEST_CASES.md`.

## Seed — synthetic dataset

Command: `.venv/bin/python scripts/seed_data.py --reset`

```
Seeded: {'risks': 25, 'controls': 83, 'audits': 3, 'findings': 9,
'vendors': 8, 'policies': 10, 'incidents': 12, 'splunk_events': 200, 'users': 4}
```

Controls: 43 NIST CSF 2.0 + 20 ISO 27001:2022 + 20 SOC 2 = 83.

## Dashboard figures (computed from the seeded database)

Command: Python queries over `data/securegrc.db` (see DEVELOPMENT_LOG.md for
the exact script).

| Figure | Value |
|---|---|
| Overall risk score (mean residual, open risks) | 6.08 |
| Risks total / open | 25 / 23 |
| Open risks by residual severity | Critical 0, High 2, Medium 15, Low 6 |
| All risks by inherent severity | Critical 2, High 11, Medium 12 |
| Controls total / implemented | 83 / 25 (30.1%) |
| NIST CSF 2.0 | 43 controls, 14 implemented (32.6%), avg maturity 3.0/5 |
| ISO 27001:2022 | 20 controls, 5 implemented (25.0%), avg maturity 3.05/5 |
| SOC 2 | 20 controls, 6 implemented (30.0%), avg maturity 3.05/5 |
| Open audit findings | 8 |
| Pending remediation (open risks, treatment Mitigate) | 21 |
| Vendors high/critical inherent risk | 3; approved 3 of 8 |
| Incidents (simulated) | 12 total; Critical 2, High 5, Medium 4, Low 1; 5 open |
| Policies approved | 7 of 10 |
| Splunk events (synthetic) | 200 — failed_login 68, successful_login 78, privileged_activity 19, unusual_access 18, malware_alert 17; by severity Critical 17, High 37, Medium 68, Low 78 |

## Streamlit smoke test

Command: `streamlit run app.py --server.port 8501 --server.headless true`,
then `curl http://localhost:8501/`.

```
streamlit HTTP 200
```

The login page HTML was returned. The server was then stopped. This proves
the app loads — it is not a usability test, and no dashboard screenshot
was taken here (headless VM has no browser screenshot tool).

## FastAPI smoke test

Command: `uvicorn api:app --port 8001`, then curl `/health` and `/dashboard`.

```
{"status":"ok","splunk":"SIMULATED"}
{"overall_risk_score":6.08,"total_risks":25,"open_risks":23,
 "controls_implemented":25,"controls_total":83,"open_findings":8,
 "splunk_events":200}
```

## PDF export

Test M12 (`test_pdf_export_produces_bytes`) verified `export_pdf()` returns
bytes starting with `%PDF` and longer than 500 bytes, using reportlab 5.1.3.

## Diagrams

Command: `.venv/bin/python scripts/make_diagrams.py`

```
wrote docs/architecture.png
wrote docs/screenshots/risks-by-severity.png [0, 2, 15, 8]
wrote docs/screenshots/controls-by-framework.png
  {'NIST CSF 2.0': [14, 15, 14, 0], 'ISO 27001:2022': [5, 5, 5, 5],
   'SOC 2': [6, 7, 7, 0]}
```

## What was NOT verified — do not claim it

- **No real Streamlit dashboard screenshot exists.** Take one by running
  `streamlit run app.py` on your own machine and screenshotting the browser.
- **No live Splunk connection.** All Splunk figures are synthetic; no SPL
  query was executed in Splunk.
- **No PostgreSQL test.** The migration path is documented, not run.
- **No real audit, certification, or compliance result.** All findings,
  scores, and assessments are synthetic lab data.
- **No performance, latency, or load measurement.**

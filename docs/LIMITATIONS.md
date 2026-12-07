# Limitations — SecureGRC

Honest limits of this lab project. Read before demonstrating it.

1. **All data is synthetic.** The company, people, vendors, risks, audits,
   findings, and incidents are invented. Nothing here is a real audit,
   assessment, or compliance result.
2. **Splunk is simulated, not live.** No Splunk instance is installed or
   connected. The 200 events are generated locally, the SPL queries were
   never executed in Splunk, and the status page says SIMULATED. Connecting
   a real Splunk is a future step (see FUTURE.md).
3. **No certification is provided.** The ISO 27001 module is a gap
   assessment against Annex A; the SOC 2 module is a readiness assessment.
   Neither certifies anything and neither replaces an independent audit.
4. **Risk scores are a teaching model.** Likelihood × impact with a simple
   control-effectiveness factor is not a calibrated enterprise risk model.
   Scores do not predict real loss.
5. **ISO 27001 coverage is partial in the app.** All 93 Annex A controls
   are listed in `src/frameworks.py`, but only 20 are tracked as controls
   in the seeded database. The other 73 would need to be added as controls
   to be assessed in the UI.
6. **NIST CSF subcategories are a representative subset.** All 22
   Categories are present; the lab tracks 43 Subcategories of the 106 in
   CSF 2.0.
7. **Authentication is demo-grade.** Demo passwords are documented and
   weak by design (admin123 etc.). There is no password reset, no MFA, no
   session expiry, and no rate limiting. The FastAPI layer has no auth at
   all — do not expose it publicly.
8. **PostgreSQL is documented, not tested.** The migration notes in
   ARCHITECTURE.md were not run against a real PostgreSQL instance.
9. **No real dashboard screenshot.** The headless VM has no browser
   screenshot tool. Charts in `docs/screenshots/` are real matplotlib
   charts from the seeded database, not Streamlit screenshots.
10. **Single-user SQLite.** Concurrent writes are not tested; this is a
    local demo, not a multi-user production system.
11. **Reports are simple.** PDFs are plain text-based reportlab documents,
    not formatted enterprise reports; the risk-trend chart uses synthetic
    monthly counts labelled as such.

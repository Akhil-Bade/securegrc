# Future Enhancements — SecureGRC

1. **Live Splunk connection — HEC send path implemented, read-back still open.** `SplunkHECClient` (HEC event POST, connection test, status) is done and unit-tested with mocked HTTP, but untested against a real Splunk — see `docs/SPLUNK_SETUP.md`. Remaining: verify it on a real trial, add a UI action to send an incident to HEC, and add a REST API / SDK search path to read events back into SecureGRC (HEC is send-only).
2. **Full ISO 27001 coverage.** Add the remaining 73 Annex A controls as
   tracked controls and a formal Statement of Applicability document generator.
3. **Full NIST CSF 2.0 subcategory coverage.** Add the remaining 63
   Subcategories and CSF Profiles / Tiers (Partial, Risk-Informed,
   Repeatable, Adaptive).
4. **PostgreSQL migration.** Run the documented migration, add connection
   configuration via environment variables, and test with real PostgreSQL.
5. **Production authentication.** Replace demo credentials with a proper
   user store, password reset, MFA, session expiry, rate limiting, and
   authentication on the FastAPI layer.
6. **Evidence attachments.** File upload for control evidence (currently
   evidence is a text reference only).
7. **Email/notification workflow.** Reminders for remediation deadlines and
   policy review dates.
8. **Risk trend from real history.** Store dated risk snapshots so the trend
   chart uses recorded history instead of synthetic monthly counts.
9. **PDF report formatting.** Styled reportlab templates with tables, headers,
   and the company logo.
10. **Multi-user concurrency.** Move writes behind a proper transaction layer
    and test concurrent use.

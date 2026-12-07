# Interview Preparation — SecureGRC

## Resume bullet

Built SecureGRC, an enterprise-style Governance, Risk & Compliance platform in Python (Streamlit, FastAPI, SQLite, Plotly) with 10 modules — risk management, NIST CSF 2.0, ISO 27001:2022, SOC 2 readiness, audit, vendor risk, policy, simulated Splunk SIEM, and reporting — on a synthetic dataset (25 risks, 83 controls, 200 Splunk events), with PBKDF2 authentication, role-based access, audit logging, and 45 passing pytest tests.

## GitHub description

SecureGRC — Enterprise Governance, Risk & Compliance Management System. Python, Streamlit, FastAPI, SQLite, Plotly. Risk register with scoring, NIST CSF 2.0 / ISO 27001:2022 / SOC 2 mappings, audits, vendors, policies, simulated Splunk SIEM, PDF/CSV reports. Synthetic data only; 45 pytest tests passing.

## 2-minute explanation

"SecureGRC is a working GRC platform I built in Python to learn governance, risk, and compliance hands-on. It has a risk register with likelihood-times-impact scoring, mappings to NIST CSF 2.0, ISO 27001 Annex A, and SOC 2, plus audit, vendor, and policy modules. It also ingests synthetic Splunk events and maps them to risks and controls, and it generates eight reports as PDF or CSV. Everything runs on a fictional company with synthetic data — 25 risks, 83 controls, 200 Splunk events — and it's all tested: 45 pytest tests passing. The Splunk part is simulated by default, and I'm upfront about that: the app labels it SIMULATED, and a real HEC mode is implemented but untested against a live Splunk. The point is I can show a recruiter the dashboard, add a risk live, and explain every number, because every figure comes from the database."

## 10-minute technical walkthrough

1. **Start the app** (`streamlit run app.py`), sign in as admin/admin123 — demo credentials, hashed with PBKDF2, 200k iterations.
2. **Dashboard**: overall risk score 6.08 is the mean residual score of open risks; severity bars, 5×5 heat map, framework progress, incident pie — all computed from SQLite, no hard-coded numbers. Show the code path: `app.py` → `fetch_all` → `src/risk.py`.
3. **Risk Register**: open R-001 (brute force, 4×5=20 inherent Critical, 0.5 effectiveness → residual 10 High). Explain the scoring model and the treatment options; note only admin can record Accept.
4. **Frameworks**: NIST CSF 2.0 — six Functions, 22 Categories; ISO 27001 — all 93 Annex A controls listed, 20 tracked; SOC 2 — readiness only, not an examination. Show gap analysis.
5. **Audits**: AUD-001 with finding F-003 (shared admin account, Critical) and its corrective action plan.
6. **Vendors**: CyberSec MSSP, risk score 81, Conditionally Approved.
7. **Policies**: POL-005 password policy, marked EXAMPLE template.
8. **Splunk**: status SIMULATED; 200 synthetic events; SPL library; incident INC-001 mapped to R-001 and control PR.AA-03.
9. **Reports**: generate the executive summary, download CSV and PDF.
10. **Tests**: run `pytest -q` — 33 passing — and explain the boundary tests.

## 40 technical Q&A

### GRC fundamentals

**Q1. What is GRC?**
Governance, Risk, and Compliance — the integrated way an organization sets direction (governance), manages uncertainty (risk), and meets obligations (compliance). In SecureGRC, governance is the policy and role structure, risk is the register and scoring, compliance is the framework mappings.

**Q2. What is a risk register?**
A central record of identified risks with owner, category, likelihood, impact, treatment, status, and due date. SecureGRC's register holds 25 synthetic risks; the UI filters by category and owner.

**Q3. How do you calculate inherent vs residual risk?**
Inherent = likelihood × impact before controls. Residual = inherent × (1 − control effectiveness). Example: R-001 is 4×5=20 inherent (Critical); with 0.5 effectiveness the residual is 10 (High).

**Q4. What are the four risk treatment options?**
Mitigate (reduce likelihood/impact), Accept (live with it, documented, admin-only here), Transfer (e.g. insurance or outsourcing), Avoid (stop the activity). R-016 is an accepted risk with a written rationale.

**Q5. What is risk appetite?**
The amount and type of risk an organization is willing to take to meet its objectives. In NIST CSF 2.0 it's GV.RM-02 — risk appetite and tolerance statements. SecureGRC models it implicitly through severity bands and acceptance records, not as a separate appetite statement.

**Q6. What is a risk heat map?**
A 5×5 grid of likelihood vs impact showing where risks cluster. SecureGRC renders one with Plotly from the live risk table — R-001 sits in the top-right (likelihood 4, impact 5).

**Q7. What is the difference between a threat, a vulnerability, and a risk?**
A threat is a potential cause of harm (e.g. credential-guessing attackers), a vulnerability is a weakness (e.g. no MFA on VPN), and risk is the combination — likelihood × impact of the threat exploiting the vulnerability. R-001 combines all three.

**Q8. What is control effectiveness?**
How well a control reduces risk, expressed here as 0.0–1.0. It drives residual risk. It is an assessed judgement in the lab, not a measured value — I don't claim measured effectiveness.

### NIST CSF 2.0

**Q9. What are the six Functions of NIST CSF 2.0?**
Govern, Identify, Protect, Detect, Respond, Recover. Govern was added in CSF 2.0 (it was not a Function in CSF 1.1).

**Q10. What does the Govern Function cover?**
Organizational context, risk management strategy, roles and responsibilities, policy, oversight, and supply-chain risk management (categories GV.OC, GV.RM, GV.RR, GV.PO, GV.OV, GV.SC).

**Q11. Give an example of a Protect control in your project.**
PR.AA-03 — users, services, and hardware are authenticated. In SecureGRC it's a control mapped to incident INC-001 (brute-force attack on the VPN).

**Q12. How is Detect different from Respond?**
Detect (DE.CM, DE.AE) is continuous monitoring and adverse-event analysis — finding that something happened. Respond (RS.MA, RS.AN, RS.CO, RS.MI) is what you do after — manage, analyze, communicate, and mitigate the incident.

**Q13. What is a CSF Profile?**
A Profile is a selection of Functions, Categories, and Subcategories tailored to an organization's goals — a Current Profile (where you are) and a Target Profile (where you want to be). SecureGRC doesn't implement Profiles yet; that's a documented future item.

**Q14. What are CSF Tiers?**
Tiers (Partial, Risk-Informed, Repeatable, Adaptive) describe how rigorously an organization manages cybersecurity risk. SecureGRC uses a 1–5 maturity scale per control instead, which is similar in spirit but not the CSF Tier model — I say that honestly.

**Q15. How did you assess NIST controls in the app?**
Each control has an implementation status, effectiveness, maturity 1–5, evidence reference, and last-assessed date. `framework_progress()` computes the percentage implemented and average maturity per framework.

### ISO 27001:2022

**Q16. What is ISO/IEC 27001:2022?**
The international standard for an Information Security Management System (ISMS). It requires a risk assessment, a Statement of Applicability, and controls from Annex A.

**Q17. How many Annex A controls are there, and how are they grouped?**
93 controls in four themes: A.5 Organizational (37), A.6 People (8), A.7 Physical (14), A.8 Technological (34). All 93 are listed in `src/frameworks.py`; 20 are tracked in the lab database.

**Q18. What is a Statement of Applicability (SoA)?**
A document stating which Annex A controls apply, which are excluded (with justification), and how each is implemented. In SecureGRC the SoA is represented by each control's implementation status and evidence reference — a formal SoA document generator is a future item.

**Q19. Does your application provide ISO 27001 certification?**
No. It tracks a gap assessment against Annex A. Certification requires an independent audit by an accredited certification body. The app and README state this explicitly.

**Q20. Give an example of an Annex A control and its implementation.**
A.8.2 Privileged access rights — in the lab it's tracked as a control, and the audit finding F-003 (shared admin account) shows what happens when it isn't implemented.

**Q21. What is the difference between ISO 27001 and ISO 27002?**
27001 is the certifiable standard with requirements for an ISMS; 27002 is guidance on implementing the Annex A controls. SecureGRC tracks against 27001's Annex A.

### SOC 2

**Q22. What is SOC 2?**
An AICPA attestation framework based on Trust Services Criteria. A service organization is examined by an independent auditor, who issues a SOC 2 report.

**Q23. What are the five Trust Services Criteria?**
Security, Availability, Processing Integrity, Confidentiality, Privacy. Security (the Common Criteria CC1–CC9) is mandatory in every SOC 2 examination; the others apply only when in scope.

**Q24. What is the difference between SOC 2 Type I and Type II?**
Type I assesses the design of controls at a point in time; Type II assesses design and operating effectiveness over a period (typically 3–12 months).

**Q25. Is your SOC 2 module an examination?**
No — it's a readiness assessment. It tracks criteria, owners, status, and gaps so an organization can prepare. No SOC 2 report or opinion is claimed anywhere.

**Q26. Give an example of a SOC 2 criterion in your project.**
CC6.1 — logical access security over infrastructure, data, and software. It's tracked as a control with implementation status and evidence.

### Audit, vendor, policy

**Q27. How does the audit module work?**
An audit has scope, objectives, auditor, dates, and status. Findings link to an audit, carry severity, owner, due date, and a corrective action plan (CAP). AUD-001 has 5 findings; F-003 is Critical.

**Q28. What is a corrective action plan?**
The documented fix for a finding, with an owner and due date. Example: F-003's CAP is "Remove shared account; issue named privileged accounts with MFA", due 2026-12-31.

**Q29. How do you score vendor risk?**
Each vendor has an inherent risk rating, a 0–100 risk score, a questionnaire score (0–100), assessment status, and approval status. CyberSec MSSP scores 81 (Critical inherent risk) and is only Conditionally Approved.

**Q30. What data do you assess for a vendor?**
What data they handle, their access level (None/Limited/Privileged), compliance evidence (e.g. SOC 2 report), and questionnaire results. V-005 (office supplies, no data) scores 12; V-007 (MSSP, privileged access to logs) scores 81.

**Q31. What makes a good policy?**
Clear ownership, version, approval, review date, and acknowledgement tracking. SecureGRC tracks all of these; the content itself is marked EXAMPLE template — policies must be adapted, not copied blindly.

### Splunk

**Q32. How is Splunk integrated?**
By default it is simulated — 200 synthetic events generated with seed 42, stored in SQLite, mapped to risks and controls, and the status page says SIMULATED / NOT CONNECTED. A real HEC mode is also implemented (`SplunkHECClient` in `src/splunk.py`, stdlib urllib, env `SPLUNK_HEC_URL` / `SPLUNK_HEC_TOKEN`, sourcetype `cyber:grc`, index `sec_lab`), with a "Test Splunk connection" button and 12 mocked-HTTP unit tests — but it has **not** been tested against a live Splunk; the mode only flips to REAL after a successful test, and `docs/SPLUNK_SETUP.md` documents the trial setup on your own PC. The SPL library (6 queries) is written for a real Splunk index and ready to run in a trial.

**Q33. What SPL queries did you write?**
Failed logins (5+ from one IP), suspicious auth, privileged account activity, unusual access (3+ hosts per user), incident trends by day, and top source IPs by failed logins.

**Q34. How do Splunk events map to risks?**
By documented rules: failed_login → R-001 (brute force), privileged_activity → R-004 (privileged access), malware_alert → R-002 (malware). Incidents carry both a risk_id and a control_id — e.g. INC-001 maps to R-001 and PR.AA-03.

**Q35. What would you change to connect real Splunk?**
The HEC send path is already built (`SplunkHECClient`, test button, `/health` mode) — what remains is verifying it on a real Splunk Enterprise trial per `docs/SPLUNK_SETUP.md` (account, install, index, HEC token, env vars, test). After that, the next step is a REST API / SDK search path to read events back into SecureGRC, since HEC is send-only. That's documented in FUTURE.md.

### Risk assessment examples

**Q36. Walk me through one risk assessment.**
R-009, ransomware disrupting the core system: likelihood 2 (unlikely but possible), impact 5 (halts transactions) → inherent 10 (High). Controls (offline backups, segmentation) at 0.6 effectiveness → residual 4 (Low). Treatment Mitigate, owner CISO, due 2027-05-01, plan includes quarterly backup tests and a tabletop exercise.

**Q37. When would you accept a risk?**
When likelihood is low, impact is manageable, and mitigation costs more than the risk warrants — documented with rationale and a review date, approved by an admin. R-016 (supply-chain compromise, likelihood 1) is accepted with a written rationale and annual review.

### Troubleshooting

**Q38. The dashboard shows "Database not found". What do you do?**
Run `python scripts/seed_data.py --reset` to create `data/securegrc.db`, then restart Streamlit.

**Q39. A read_only user can't add a risk. Is that a bug?**
No — by design. `WRITE_PERMISSIONS` in `src/auth.py` gives read_only no write modules, and the UI hides the form. Sign in as analyst or admin to write.

**Q40. A test fails after I change the seed data. What broke?**
Likely a test asserting an exact seed count (e.g. 25 risks, 8 open findings) or a specific mapping. Update the seed and the test together, and re-run `pytest -v` to see which assertion failed — the tests are written to catch exactly that drift.

## Challenges, failures, learnings

- **Challenge:** keeping dashboard figures honest — solved by computing everything from the database in `app.py` and `src/reports.py`; no hard-coded numbers anywhere.
- **Challenge:** representing three frameworks without duplicating control logic — solved with one `controls` table keyed by framework + reference.
- **Failure found during build:** the first seed run produced 83 controls, not the ~40 planned, because all 43 NIST subcategories were included — kept, because more coverage is better, and the test asserts ≥40.
- **Learning:** a GRC tool's credibility comes from traceability — every number must be traceable to a record, and every limitation stated. That's why the Splunk status is SIMULATED in the UI itself, not buried in docs.

# Ownership — SecureGRC

## Why I built this

I am transitioning into cybersecurity and want to demonstrate practical GRC
knowledge — not just framework names, but a working system: a risk register
with real scoring, NIST CSF 2.0 / ISO 27001:2022 / SOC 2 mappings, audits,
vendors, policies, Splunk-style event data, and reports I can generate live.

I built this with AI as a tutor and pair-programmer: I specified the
modules, reviewed the code, ran the tests, and verified the outputs. I can
walk through every file live and explain what it does — and I will say so
honestly if a line is beyond what I understand yet.

## What is mine to claim

- I designed the module structure and the seeded enterprise scenario.
- I can explain the risk scoring model, the RBAC rules, the Splunk
  simulation boundary, and every dashboard figure (all come from the
  database — I can show the query).
- I ran the tests (33 passing) and the Streamlit/FastAPI smoke tests myself.

## What I must NOT claim

- I do not hold a GRC certification, and this project is not one.
- This is not a real audit, not an ISO 27001 certification, and not a SOC 2
  examination. All data is synthetic.
- Splunk was never connected here — the integration is simulated, and I
  will say that in interviews.

## To make it yours

1. Run it yourself: `python scripts/seed_data.py --reset && streamlit run app.py`, sign in as each demo role, add a risk, add a finding, generate a report.
2. Take a real Streamlit dashboard screenshot on your machine.
3. Change the demo passwords and add your own risk scenarios.
4. Learn the 30-second explanation for each file (see INTERVIEW_PREP.md).
5. If you connect a real Splunk trial, document exactly what you verified.

# Test Cases — SecureGRC

45 tests, all passing (see TEST_RESULTS.md). Test files: `tests/test_risk.py`
(9), `tests/test_frameworks_auth.py` (11), `tests/test_modules_reports.py` (13),
`tests/test_splunk_hec.py` (12, mocked HTTP — no network).

## Risk scoring (test_risk.py)

| ID | Case | Expected |
|---|---|---|
| R1 | inherent_score(4,5) | 20 |
| R2 | inherent_score(1,1) / (5,5) | 1 / 25 |
| R3 | inherent_score(0,3), (6,3), (3,0) | ValueError |
| R4 | severity bands 1,4,5,9,10,16,17,25 | Low/Low/Medium/Medium/High/High/Critical/Critical |
| R5 | residual_score(4,5,0.5)=10 < inherent 20; (5,5,1.0)=1; (2,2,0.0)=4 | as stated |
| R6 | residual with effectiveness 1.5 / -0.1 | ValueError |
| R7 | risk_reduction_pct(4,5,0.5)=50.0; (2,2,0.0)=0.0 | as stated |
| R8 | heatmap_counts groups (4,5)x2, (1,1)x1 | as stated |
| R9 | overall_risk_score([])=0.0; ignores Closed risks | 4.0 for the mixed case |

## Frameworks and auth (test_frameworks_auth.py)

| ID | Case | Expected |
|---|---|---|
| F1 | NIST CSF has 6 Functions GV/ID/PR/DE/RS/RC | exact set |
| F2 | 22 NIST Categories cover all 6 Functions | 22 |
| F3 | ISO Annex A has 93 controls: A.5=37, A.6=8, A.7=14, A.8=34 | exact counts |
| F4 | SOC 2 has 5 categories; CC6.1 is Security | exact |
| F5 | framework_progress math (2/4 implemented = 50%, avg maturity 2.0) | exact |
| F6 | maturity_label 1=Initial, 5=Optimized | exact |
| F7 | seed counts: 25 risks, 3 audits, 9 findings, 8 vendors, 10 policies, 12 incidents, 200 events, ≥40 controls, 4 users | exact |
| F8 | password hash round-trip; wrong password fails; hash != plaintext | as stated |
| F9 | password < 8 chars rejected | ValueError |
| F10 | RBAC matrix: read_only writes nothing; analyst cannot write audits; auditor writes findings only | exact |
| F11 | only admin can accept risk | exact |

## Modules, Splunk, reports (test_modules_reports.py)

| ID | Case | Expected |
|---|---|---|
| M1 | audit finding creation and retrieval | stored with severity/status |
| M2 | findings link to existing audits; exactly 1 Critical finding | as stated |
| M3 | vendor scores 0–100; approval values valid; 1 Critical vendor (CyberSec MSSP) | as stated |
| M4 | all 10 policies marked EXAMPLE; acknowledgement 0–1 | as stated |
| M5 | Splunk status is SIMULATED, connected=False | exact |
| M6 | synthetic event generation is deterministic (seed 42) | identical lists |
| M7 | ingestion of 30 events stores 30 | exact |
| M8 | event→risk mapping: failed_login → R-001 | as stated |
| M9 | SPL library covers failed login, privileged, unusual, incident trend; all use index= | as stated |
| M10 | all 8 reports generate >100 chars and mention synthetic | as stated |
| M11 | risk register CSV header + R-001 + row count | exact |
| M12 | PDF export produces bytes starting %PDF, >500 bytes | as stated |
| M13 | remediation tracking: 8 open findings; report states "Open audit findings: 8" | exact |

## Splunk HEC — real client, mocked HTTP (test_splunk_hec.py)

All HTTP is mocked by patching `src.splunk._hec_request`; no network is used.

| ID | Case | Expected |
|---|---|---|
| H1 | HEC config defaults (no token) | URL https://localhost:8088, empty token, verify_ssl False |
| H2 | HEC config from env (URL/token/verify_ssl) | values read, trailing slash stripped |
| H3 | client event/health URLs with trailing-slash URL | `/services/collector/event`, `/services/collector/health` |
| H4 | payload fields | sourcetype cyber:grc, index sec_lab, host/source securegrc, int time |
| H5 | send_event with no token | simulated result, `_hec_request` never called |
| H6 | send_event success (mocked 200) | sent True, mode REAL, correct method/URL/token/payload |
| H7 | send_event HTTP error | sent False, mode REAL, error contains the message |
| H8 | test_connection success (mocked health 200) | ok True, get_status/integration_status mode REAL |
| H9 | test_connection with no token | ok False, detail names SPLUNK_HEC_TOKEN, mode SIMULATED |
| H10 | test_connection failure (mocked URLError) | ok False, detail contains the error, mode SIMULATED |
| H11 | send_incident wraps fields | event_type incident, incident_id/severity/risk_id/control_id preserved |
| H12 | token set but untested | mode SIMULATED, token_configured True, note says not verified |

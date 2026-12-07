# Splunk Setup — connecting SecureGRC to a real Splunk (Windows)

> **Status: NOT TESTED HERE.** Every step below must be run on your own
> PC. No Splunk instance exists in this environment, no Splunk account
> exists here, and no live connection has been verified. Until you
> complete these steps and the app shows **REAL**, SecureGRC runs in
> **SIMULATED** mode with synthetic events — that is the honest default.
>
> What this guide does: it lets SecureGRC send GRC incidents/events to
> your Splunk Enterprise trial through the HTTP Event Collector (HEC),
> and lets you run the SPL queries from the
> [splunk-siem-integration](https://github.com/Akhil-DSec/splunk-siem-integration)
> repo against those events. It does **not** make Splunk free, and it
> does **not** certify anything.

## What you need

- A Windows PC (Splunk Enterprise trial also runs on Linux/macOS — the
  Splunk download page has all three; the steps below are Windows).
- A Splunk account (free to create; needed to download Splunk).
- About 30–45 minutes for the first install, plus the SecureGRC steps.

## Step 1 — Create a Splunk account and download Splunk Enterprise trial [NOT TESTED HERE]

1. Go to https://www.splunk.com and create a free account (sign up).
2. Download **Splunk Enterprise** (the trial). Licensing, as published
   by Splunk: the download starts as a **60-day trial, 500 MB/day, no
   credit card**, and then converts to Splunk Free (500 MB/day, no
   alerting). Do the alert demo inside the 60 days if you want alerts.
3. Run the installer. Accept the defaults (installs to
   `C:\Program Files\Splunk`, Splunk Web on port 8000). Create an admin
   username/password when asked — **write it down**; there is no reset
   without reinstalling.
4. Open http://localhost:8000 and sign in with the admin account you
   just created. If the page does not load, check that the Splunk
   service is running (Services → Splunkd).

## Step 2 — Create the `sec_lab` index [NOT TESTED HERE]

SecureGRC sends events to index `sec_lab` with sourcetype `cyber:grc`.
Create that index before the token, or HEC will reject the events.

1. In Splunk Web: **Settings → Indexes → New Index**.
2. Index name: `sec_lab`. Leave the rest at defaults and save.
3. This matches `conf/indexes.conf` in the
   [splunk-siem-integration](https://github.com/Akhil-DSec/splunk-siem-integration)
   repo, which defines the same index and the `cyber:*` sourcetypes.

## Step 3 — Enable HEC and create a token [NOT TESTED HERE]

1. In Splunk Web: **Settings → Data Inputs → HTTP Event Collector**.
2. Click **Global Settings** (top right): set **All Tokens** to
   **Enabled**, set **Default Index** to `sec_lab`, and note the
   **HTTP Port Number** — default is **8088**. Save.
3. Back on the HTTP Event Collector page, click **New Token**:
   - Name: `securegrc` (any name works).
   - Source type: **Select** → `cyber:grc` (type it in if it is not
     listed — the sourcetype is created when the first event arrives).
   - Allowed indexes: select `sec_lab`; set **Default Index** to
     `sec_lab`.
   - Finish and **copy the token value** — it is shown once. Treat it
     like a password: it lets anyone send events to your Splunk.
4. If port 8088 is blocked by Windows Firewall, allow `splunkd` through
   the firewall, or change the HEC port in Global Settings.

## Step 4 — Set the environment variables [NOT TESTED HERE]

Before starting SecureGRC, set these in the same terminal you will run
Streamlit from (PowerShell):

```powershell
$env:SPLUNK_HEC_URL = "https://localhost:8088"
$env:SPLUNK_HEC_TOKEN = "paste-your-token-here"
# SPLUNK_VERIFY_SSL defaults to false (Splunk trial uses a self-signed
# certificate). Only set it to true if you installed a trusted cert:
# $env:SPLUNK_VERIFY_SSL = "true"
```

Notes:

- `SPLUNK_HEC_URL` defaults to `https://localhost:8088` if unset, so
  you only strictly need the token — but set the URL explicitly if
  your Splunk runs on another host or port.
- **Never commit the token to Git.** It is read from the environment
  only; SecureGRC never writes it to disk.
- To switch back to simulated mode, close the terminal (or run
  `Remove-Item Env:SPLUNK_HEC_TOKEN`) and restart SecureGRC.

## Step 5 — Run SecureGRC and test the connection [NOT TESTED HERE]

1. In the same PowerShell window (so the env vars are visible):
   ```powershell
   cd <your-securegrc-folder>
   .\.venv\Scripts\Activate.ps1
   streamlit run app.py
   ```
2. Sign in as `admin` / `admin123` (demo credentials — change them
   before any real use).
3. Open the **Splunk SIEM** page in the sidebar. It will still say
   **SIMULATED** until the test succeeds.
4. Press **Test Splunk connection**.
   - **Success:** the page shows **REAL** with the HEC URL, and the
     sidebar caption changes to REAL. The test sends one
     `hec_test` event to Splunk.
   - **Failure:** the page shows the exact error (for example,
     `connection refused` if Splunk is not running, or an HTTP 403 if
     the token is wrong). Fix the cause named in the error and test
     again — do not edit the code to hide the error.
5. The FastAPI health check also reflects the mode:
   `GET http://localhost:8000/health` returns
   `{"status": "ok", "splunk": "REAL"}` only after a successful test.

## Step 6 — See the events in Splunk and run the SPL queries [NOT TESTED HERE]

1. In Splunk Web, open **Search & Reporting** and run:
   ```
   index=sec_lab sourcetype=cyber:grc
   ```
   You should see the `hec_test` event from step 5. If not, check
   that the index name and token match steps 2–3.
2. Send a real incident from SecureGRC: the HEC client
   (`src/splunk.py`, `send_incident()`) posts incidents with
   `event_type=incident`, severity, `risk_id`, and `control_id`.
   (A UI button for this is a future enhancement — see FUTURE.md.)
3. Run the SPL queries from the splunk-siem-integration repo
   (`spl/q01_failed_logins_by_user_ip.spl` … `q18_odd_hour_logins.spl`)
   in Splunk Search. They query `index=sec_lab` and the `cyber:*`
   sourcetypes; the sample logs in that repo's `sample_logs/` can be
   uploaded as file inputs if you want the full 916-event dataset
   alongside the SecureGRC events.
4. Take screenshots of the dashboard and search results — those are
   the verified screenshots this project could not produce in a
   headless VM. Save them under `docs/screenshots/` with a note of
   the date and Splunk version.

## Troubleshooting [NOT TESTED HERE]

| Symptom | Likely cause | Fix |
|---|---|---|
| `connection refused` / `URLError` | Splunkd not running, or wrong port | Start the Splunk service; check the HEC port in Global Settings |
| HTTP 403 | Token wrong, disabled, or HEC globally disabled | Re-copy the token; check Global Settings → All Tokens: Enabled |
| HTTP 400 / events not in `sec_lab` | Index does not exist or token's default index differs | Create the index (step 2); check the token's allowed/default index |
| SSL / certificate error | Self-signed cert with verification on | Leave `SPLUNK_VERIFY_SSL` unset (false) for a trial install |
| Page stays SIMULATED after a good test | App restarted — REAL is per-session | Press Test again after each restart; this is by design |

## What this does NOT do

- It does not pull historical Splunk data into SecureGRC (HEC is
  send-only; reading events back needs the Splunk REST API / SDK and
  is a future enhancement).
- It does not make the 200 synthetic events "real" — they stay local
  in SQLite and are labelled SIMULATED until you ingest real data.
- It does not provide ISO 27001 certification or a SOC 2 examination.

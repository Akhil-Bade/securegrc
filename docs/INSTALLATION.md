# Installation — SecureGRC

## Requirements

- Python 3.12 (tested on 3.12.3)
- pip, venv
- About 150 MB disk for the virtual environment; the database is under 1 MB

## Steps

```bash
# 1. Clone (or unzip) the project
git clone https://github.com/Akhil-DSec/securegrc.git
cd securegrc

# 2. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Seed the synthetic database (creates data/securegrc.db)
python scripts/seed_data.py --reset

# 5. Run the app
streamlit run app.py
```

Open http://localhost:8501.

## Demo accounts (lab only — change before any other use)

| Username | Password | Role |
|---|---|---|
| admin | admin123 | admin |
| analyst | analyst123 | grc_analyst |
| auditor | auditor123 | auditor |
| reader | reader123 | read_only |

Passwords are hashed with PBKDF2-HMAC-SHA256 (200,000 iterations). To add a
user, hash a password with `src.auth.hash_password()` and insert it into the
`users` table, or extend `scripts/seed_data.py`.

## Optional: FastAPI

```bash
uvicorn api:app --port 8000
# GET http://localhost:8000/health
# GET http://localhost:8000/dashboard
```

Read-only endpoints. Do not expose publicly without adding authentication.

## Optional: regenerate diagrams

```bash
python scripts/make_diagrams.py
# writes docs/architecture.png and docs/screenshots/*.png
```

## Run the tests

```bash
python -m pytest -v
# 33 passed (verified Dec 7, 2026, in 4.38s)
```

## Troubleshooting

- **"Database not found"** in Streamlit: run `python scripts/seed_data.py --reset` first.
- **Port 8501 in use**: `streamlit run app.py --server.port 8502`.
- **PDF download warns it is unavailable**: reportlab is missing — reinstall requirements.
- **Splunk pages show SIMULATED**: expected. No live Splunk is configured; see `docs/LIMITATIONS.md`.
- **A read_only user sees no add/edit forms**: by design — see `src/auth.py` `WRITE_PERMISSIONS`.

"""Authentication and role-based access control for SecureGRC.

Passwords are hashed with PBKDF2-HMAC-SHA256 (stdlib hashlib, 200k
iterations, per-user random salt) — no plaintext passwords are stored.
Demo users are seeded by scripts/seed_data.py. These are DEMO credentials
for a local lab only; change them before any other use.

Roles:
- admin: full access, including user management and risk acceptance.
- grc_analyst: create/edit risks, controls, vendors, policies, incidents.
- auditor: create/edit audits and findings; read-only elsewhere.
- read_only: no writes at all.

Permission rules are enforced in can_write(); the Streamlit UI hides
write controls for read_only users, and the API layer must check too.
"""
from __future__ import annotations

import hashlib
import hmac
import os

ROLES = ["admin", "grc_analyst", "auditor", "read_only"]

# role -> modules the role may write to ("*" = all)
WRITE_PERMISSIONS = {
    "admin": {"*"},
    "grc_analyst": {"risks", "controls", "vendors", "policies", "incidents", "frameworks", "splunk"},
    "auditor": {"audits", "findings"},
    "read_only": set(),
}


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Return 'salt_hex$hash_hex' using PBKDF2-HMAC-SHA256, 200,000 iterations."""
    if len(password) < 8:
        raise ValueError("password must be at least 8 characters")
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, hash_hex = stored.split("$")
    except ValueError:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 200_000)
    return hmac.compare_digest(digest.hex(), hash_hex)


def can_write(role: str, module: str) -> bool:
    allowed = WRITE_PERMISSIONS.get(role, set())
    return "*" in allowed or module in allowed


def can_accept_risk(role: str) -> bool:
    """Risk acceptance is a governance decision: admin only."""
    return role == "admin"

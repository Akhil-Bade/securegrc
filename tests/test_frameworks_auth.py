"""Tests for frameworks, database seeding, auth, and RBAC."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.auth import can_accept_risk, can_write, hash_password, verify_password
from src.database import fetch_all, init_db
from src.frameworks import (ISO_ANNEX_A, NIST_CATEGORIES, NIST_FUNCTIONS,
                            SOC2_CATEGORIES, SOC2_CRITERIA, framework_progress,
                            gap_controls, maturity_label)
from scripts.seed_data import seed


@pytest.fixture()
def db(tmp_path):
    path = str(tmp_path / "test.db")
    seed(path, reset=True)
    return path


def test_nist_csf_has_six_functions():
    assert set(NIST_FUNCTIONS) == {"GV", "ID", "PR", "DE", "RS", "RC"}
    assert NIST_FUNCTIONS["GV"] == "Govern"
    assert NIST_FUNCTIONS["RC"] == "Recover"


def test_nist_categories_cover_all_functions():
    funcs = {v[0] for v in NIST_CATEGORIES.values()}
    assert funcs == {"GV", "ID", "PR", "DE", "RS", "RC"}
    assert len(NIST_CATEGORIES) == 22


def test_iso_annex_a_has_93_controls():
    assert len(ISO_ANNEX_A) == 93
    themes = {"A.5": 0, "A.6": 0, "A.7": 0, "A.8": 0}
    for ref in ISO_ANNEX_A:
        themes[ref.rsplit(".", 1)[0]] += 1
    assert themes == {"A.5": 37, "A.6": 8, "A.7": 14, "A.8": 34}


def test_soc2_has_five_categories():
    assert SOC2_CATEGORIES == ["Security", "Availability", "Processing Integrity",
                               "Confidentiality", "Privacy"]
    assert "CC6.1" in SOC2_CRITERIA
    assert SOC2_CRITERIA["CC6.1"][0] == "Security"


def test_framework_progress_math():
    controls = [{"implementation_status": "Implemented", "maturity": 4},
                {"implementation_status": "Implemented", "maturity": 2},
                {"implementation_status": "Not Implemented", "maturity": 1},
                {"implementation_status": "Planned", "maturity": 1}]
    p = framework_progress(controls)
    assert p["total"] == 4
    assert p["implemented"] == 2
    assert p["pct_implemented"] == 50.0
    assert p["avg_maturity"] == 2.0
    assert len(gap_controls(controls)) == 2


def test_maturity_labels():
    assert maturity_label(1) == "Initial"
    assert maturity_label(5) == "Optimized"


def test_seed_counts(db):
    from src.database import connect
    conn = connect(db)
    assert len(fetch_all(conn, "risks")) == 25
    assert len(fetch_all(conn, "audits")) == 3
    assert len(fetch_all(conn, "findings")) == 9
    assert len(fetch_all(conn, "vendors")) == 8
    assert len(fetch_all(conn, "policies")) == 10
    assert len(fetch_all(conn, "incidents")) == 12
    assert len(fetch_all(conn, "splunk_events")) == 200
    assert len(fetch_all(conn, "controls")) >= 40
    assert len(fetch_all(conn, "users")) == 4


def test_password_hashing_round_trip():
    h = hash_password("correct horse battery staple")
    assert verify_password("correct horse battery staple", h) is True
    assert verify_password("wrong password", h) is False
    assert h != "correct horse battery staple"


def test_password_too_short_rejected():
    with pytest.raises(ValueError):
        hash_password("short")


def test_rbac_read_only_cannot_write():
    assert can_write("read_only", "risks") is False
    assert can_write("read_only", "audits") is False
    assert can_write("admin", "risks") is True
    assert can_write("grc_analyst", "risks") is True
    assert can_write("grc_analyst", "audits") is False
    assert can_write("auditor", "findings") is True
    assert can_write("auditor", "risks") is False


def test_only_admin_accepts_risk():
    assert can_accept_risk("admin") is True
    assert can_accept_risk("grc_analyst") is False
    assert can_accept_risk("auditor") is False

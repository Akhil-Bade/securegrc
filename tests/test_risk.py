"""Tests for SecureGRC risk scoring and database."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.risk import (heatmap_counts, inherent_score, overall_risk_score,
                      residual_score, risk_reduction_pct, severity_for_score,
                      validate_rating)


def test_inherent_score_basic():
    assert inherent_score(4, 5) == 20
    assert inherent_score(1, 1) == 1
    assert inherent_score(5, 5) == 25


def test_inherent_score_rejects_out_of_range():
    with pytest.raises(ValueError):
        inherent_score(0, 3)
    with pytest.raises(ValueError):
        inherent_score(6, 3)
    with pytest.raises(ValueError):
        inherent_score(3, 0)


def test_severity_bands():
    assert severity_for_score(1) == "Low"
    assert severity_for_score(4) == "Low"
    assert severity_for_score(5) == "Medium"
    assert severity_for_score(9) == "Medium"
    assert severity_for_score(10) == "High"
    assert severity_for_score(16) == "High"
    assert severity_for_score(17) == "Critical"
    assert severity_for_score(25) == "Critical"


def test_residual_below_inherent_when_controls_effective():
    assert residual_score(4, 5, 0.5) == 10
    assert residual_score(4, 5, 0.5) < inherent_score(4, 5)
    assert residual_score(5, 5, 1.0) == 1  # floored at 1, never 0
    assert residual_score(2, 2, 0.0) == 4  # no controls -> residual == inherent


def test_residual_rejects_bad_effectiveness():
    with pytest.raises(ValueError):
        residual_score(3, 3, 1.5)
    with pytest.raises(ValueError):
        residual_score(3, 3, -0.1)


def test_risk_reduction_pct():
    assert risk_reduction_pct(4, 5, 0.5) == 50.0
    assert risk_reduction_pct(2, 2, 0.0) == 0.0


def test_heatmap_counts():
    risks = [{"likelihood": 4, "impact": 5}, {"likelihood": 4, "impact": 5}, {"likelihood": 1, "impact": 1}]
    grid = heatmap_counts(risks)
    assert grid[(4, 5)] == 2
    assert grid[(1, 1)] == 1
    assert (3, 3) not in grid


def test_overall_risk_score_empty():
    assert overall_risk_score([]) == 0.0


def test_overall_risk_score_ignores_closed():
    risks = [{"likelihood": 5, "impact": 5, "control_effectiveness": 0.0, "status": "Closed"},
             {"likelihood": 2, "impact": 2, "control_effectiveness": 0.0, "status": "Open"}]
    assert overall_risk_score(risks) == 4.0

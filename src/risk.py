"""Risk scoring for SecureGRC.

Scoring model (configurable via RISK_CONFIG):
- Likelihood and Impact are each rated 1-5.
- Inherent risk score = likelihood x impact (range 1-25).
- Severity bands: 1-4 Low, 5-9 Medium, 10-16 High, 17-25 Critical.
- Residual risk = inherent x (1 - control_effectiveness), where
  control_effectiveness is 0.0 (no controls) to 1.0 (fully effective).
  Residual is rounded to the nearest integer and floored at 1 when the
  inherent score is >= 1, so a risk never scores 0 while it exists.
- Risk score is configurable: change the bands in RISK_CONFIG and the
  severity function follows.

This is a teaching/lab model. It is not a calibrated enterprise risk
model and no claim is made that the scores predict real loss.
"""
from __future__ import annotations

RISK_CONFIG = {
    "likelihood_min": 1,
    "likelihood_max": 5,
    "impact_min": 1,
    "impact_max": 5,
    # (min_inclusive, max_inclusive, label)
    "bands": [(1, 4, "Low"), (5, 9, "Medium"), (10, 16, "High"), (17, 25, "Critical")],
}

TREATMENTS = ["Mitigate", "Accept", "Transfer", "Avoid"]
STATUSES = ["Open", "In Progress", "Mitigated", "Accepted", "Closed"]
CATEGORIES = ["Cybersecurity", "Operational", "Compliance", "Third-Party", "Privacy", "Financial"]


def validate_rating(value: int, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if value < 1 or value > 5:
        raise ValueError(f"{name} must be between 1 and 5, got {value}")
    return value


def inherent_score(likelihood: int, impact: int) -> int:
    validate_rating(likelihood, "likelihood")
    validate_rating(impact, "impact")
    return likelihood * impact


def severity_for_score(score: int) -> str:
    if score < 1:
        raise ValueError(f"score must be >= 1, got {score}")
    for low, high, label in RISK_CONFIG["bands"]:
        if low <= score <= high:
            return label
    if score > 25:
        return "Critical"
    return "Low"


def residual_score(likelihood: int, impact: int, control_effectiveness: float) -> int:
    """Residual = inherent * (1 - effectiveness). Effectiveness 0.0-1.0."""
    if not 0.0 <= control_effectiveness <= 1.0:
        raise ValueError(f"control_effectiveness must be 0.0-1.0, got {control_effectiveness}")
    inherent = inherent_score(likelihood, impact)
    residual = round(inherent * (1.0 - control_effectiveness))
    return max(1, residual)


def risk_reduction_pct(likelihood: int, impact: int, control_effectiveness: float) -> float:
    inherent = inherent_score(likelihood, impact)
    residual = residual_score(likelihood, impact, control_effectiveness)
    if inherent == 0:
        return 0.0
    return round((inherent - residual) / inherent * 100, 1)


def heatmap_counts(risks: list[dict]) -> dict[tuple[int, int], int]:
    """Count risks per (likelihood, impact) cell for the 5x5 heat map."""
    grid: dict[tuple[int, int], int] = {}
    for r in risks:
        key = (int(r["likelihood"]), int(r["impact"]))
        grid[key] = grid.get(key, 0) + 1
    return grid


def overall_risk_score(risks: list[dict]) -> float:
    """Mean residual score across open risks, 0.0 when there are none."""
    open_risks = [r for r in risks if r.get("status") not in ("Closed", "Mitigated")]
    if not open_risks:
        return 0.0
    total = sum(
        residual_score(int(r["likelihood"]), int(r["impact"]), float(r.get("control_effectiveness", 0.0)))
        for r in open_risks
    )
    return round(total / len(open_risks), 2)

"""
Risk scoring engine (FR-11).
Aggregates check results into a final risk score and classification.
"""

from typing import Dict, Any


CLASSIFICATIONS = [
    (0,  20,  "Safe"),
    (21, 40,  "Low Risk"),
    (41, 60,  "Medium Risk"),
    (61, 80,  "High Risk"),
    (81, 100, "Critical"),
]


def compute_score(checks: Dict[str, Any]) -> Dict[str, Any]:
    """
    Aggregate numeric score contributions from all checks.

    Args:
        checks: dict of check_name -> check_result (each must have a 'score' key)

    Returns:
        dict with 'risk_score' (int 0-100) and 'classification' (str)
    """
    total = 0
    for check_name, check_result in checks.items():
        contribution = check_result.get("score", 0) or 0
        total += contribution

    # Clamp to 0–100
    risk_score = max(0, min(100, total))

    classification = _classify(risk_score)

    return {
        "risk_score": risk_score,
        "classification": classification,
    }


def _classify(score: int) -> str:
    for low, high, label in CLASSIFICATIONS:
        if low <= score <= high:
            return label
    return "Critical"

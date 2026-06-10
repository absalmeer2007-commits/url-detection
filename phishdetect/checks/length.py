"""
URL length analysis (FR-4).
"""

from typing import Dict, Any


def check_length(url: str) -> Dict[str, Any]:
    """
    Evaluate URL length as a phishing indicator.

    Returns a dict with:
        length (int)
        risk_level (str): Low / Medium / High
        score (int): informational (no fixed score from PRD for length, used in report)
        detail (str)
    """
    length = len(url)

    if length < 75:
        risk_level = "Low"
        score = 0
    elif length <= 150:
        risk_level = "Medium"
        score = 10
    else:
        risk_level = "High"
        score = 20

    return {
        "length": length,
        "risk_level": risk_level,
        "score": score,
        "detail": f"URL length is {length} characters ({risk_level} risk).",
    }

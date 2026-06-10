"""
Suspicious character detection (FR-7).
Detects @ in authority, multiple hyphens, excessive dots, encoded delimiters.
"""

import re
from urllib.parse import urlparse
from typing import Dict, Any, List

SCORE_PER_PATTERN = 10

# Encoded delimiters that don't belong inside path/query segments
ENCODED_DELIMITERS = re.compile(
    r"(%40|%2F|%3D|%3A|%3F|%26)",
    re.IGNORECASE,
)

# More than two consecutive hyphens in a label (excluding xn-- IDN prefix)
MULTI_HYPHEN = re.compile(r"(?<!xn)---+")

# File extension pattern: last dot in final segment followed by 2-6 alphanumeric chars
FILE_EXT = re.compile(r"\.[a-zA-Z0-9]{2,6}$")


def check_suspicious_chars(url: str) -> Dict[str, Any]:
    """
    Detect suspicious character patterns in URL.

    Returns a dict with:
        flagged (bool)
        score (int)
        patterns (list[str])
        detail (str)
    """
    result: Dict[str, Any] = {
        "flagged": False,
        "score": 0,
        "patterns": [],
        "detail": "No suspicious characters detected.",
    }

    patterns: List[str] = []

    try:
        parsed = urlparse(url)
    except Exception:
        return result

    # 1. @ symbol in authority component
    # urlparse puts userinfo@host in netloc
    if "@" in parsed.netloc:
        patterns.append("at_symbol_in_authority")

    # 2. Multiple consecutive hyphens in domain labels (excluding IDN xn--)
    hostname = parsed.hostname or ""
    for label in hostname.split("."):
        if label.startswith("xn--"):
            continue
        if re.search(r"---+", label):
            patterns.append("multiple_hyphens")
            break

    # 3. Excessive dots in path (> 5 dots that are not standard file extensions)
    path = parsed.path or ""
    all_dots = path.count(".")
    # Subtract the file extension dot if present
    if FILE_EXT.search(path):
        all_dots -= 1
    if all_dots > 5:
        patterns.append("excessive_dots")

    # 4. Encoded delimiters in path/query that alter interpretation
    # Check in path + query but NOT at structural boundaries
    path_and_query = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")
    if ENCODED_DELIMITERS.search(path_and_query):
        patterns.append("encoded_delimiters")

    if patterns:
        result["flagged"] = True
        result["patterns"] = patterns
        # 10 points per distinct pattern type
        result["score"] = len(patterns) * SCORE_PER_PATTERN
        result["detail"] = f"Suspicious character patterns detected: {', '.join(patterns)}."

    return result

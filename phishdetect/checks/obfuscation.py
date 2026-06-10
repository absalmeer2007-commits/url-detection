"""
URL obfuscation detection (FR-6).
Detects percent encoding, double encoding, and hexadecimal encoding.
"""

import re
from typing import Dict, Any

SCORE = 10

# Unreserved characters that should never be percent-encoded
UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")

# Pattern for any percent-encoded sequence
PERCENT_ENCODED = re.compile(r"%([0-9A-Fa-f]{2})")

# Double encoding: %25 followed by two hex chars (i.e. %25XX)
DOUBLE_ENCODED = re.compile(r"%25[0-9A-Fa-f]{2}", re.IGNORECASE)

# Hex literals appearing directly in URL string (not as %XX)
HEX_LITERAL = re.compile(r"(\\x[0-9A-Fa-f]{2}|0x[0-9A-Fa-f]{2})")


def check_obfuscation(url: str) -> Dict[str, Any]:
    """
    Detect URL encoding obfuscation techniques.

    Returns a dict with:
        flagged (bool)
        score (int)
        techniques (list[str])
        detail (str)
    """
    result: Dict[str, Any] = {
        "flagged": False,
        "score": 0,
        "techniques": [],
        "detail": "No URL obfuscation detected.",
    }

    # Check double encoding first (subset of percent encoding)
    if DOUBLE_ENCODED.search(url):
        result["techniques"].append("double_encoding")

    # Check percent-encoding of unreserved characters
    for match in PERCENT_ENCODED.finditer(url):
        hex_val = match.group(1)
        try:
            char = chr(int(hex_val, 16))
        except ValueError:
            continue
        if char in UNRESERVED:
            if "percent_encoding" not in result["techniques"]:
                result["techniques"].append("percent_encoding")
            break

    # Check hex literals
    if HEX_LITERAL.search(url):
        result["techniques"].append("hex_literal")

    if result["techniques"]:
        result["flagged"] = True
        result["score"] = SCORE  # flat one-time contribution
        result["detail"] = (
            f"URL obfuscation detected: {', '.join(result['techniques'])}."
        )

    return result

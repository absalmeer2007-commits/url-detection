"""
Subdomain abuse detection (FR-8).
Detects excessive subdomain depth and brand keywords in subdomains.
"""

import re
from urllib.parse import urlparse
from typing import Dict, Any

SCORE = 15

# Minimum brand keyword list (case-insensitive exact label match)
BRAND_KEYWORDS = {
    "paypal", "google", "amazon", "apple", "microsoft",
    "facebook", "netflix", "instagram", "twitter", "linkedin",
    "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc",
    "ebay", "dropbox", "gmail", "yahoo", "outlook",
}


def check_subdomains(url: str) -> Dict[str, Any]:
    """
    Detect subdomain abuse.

    Returns a dict with:
        flagged (bool)
        score (int)
        subdomain_count (int)
        abuse_types (list[str])
        detail (str)
        status (str): completed / inconclusive
    """
    result: Dict[str, Any] = {
        "flagged": False,
        "score": 0,
        "subdomain_count": 0,
        "abuse_types": [],
        "detail": "No subdomain abuse detected.",
        "status": "completed",
    }

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
    except Exception:
        result["status"] = "inconclusive"
        result["detail"] = "Could not parse hostname for subdomain analysis."
        return result

    if not hostname or "." not in hostname:
        return result

    parts = hostname.lower().split(".")

    # Need at least 2 parts for registered domain + TLD
    if len(parts) < 2:
        return result

    # Subdomains = everything except the last two parts (registered domain + TLD)
    subdomains = parts[:-2]
    subdomain_count = len(subdomains)
    result["subdomain_count"] = subdomain_count

    abuse_types = []

    # Excessive subdomain depth (> 3 subdomain labels)
    if subdomain_count > 3:
        abuse_types.append("excessive_subdomain_depth")

    # Brand keyword in any subdomain label (case-insensitive exact label match)
    for label in subdomains:
        if label in BRAND_KEYWORDS:
            abuse_types.append("brand_keyword_in_subdomain")
            break

    if abuse_types:
        result["flagged"] = True
        result["score"] = SCORE  # flat contribution regardless of number of abuse types
        result["abuse_types"] = abuse_types
        result["detail"] = (
            f"Subdomain abuse detected ({', '.join(abuse_types)}). "
            f"Subdomain depth: {subdomain_count}."
        )

    return result

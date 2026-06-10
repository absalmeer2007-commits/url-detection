"""
Domain analysis check (FR-2).
Checks suspicious TLDs, excessive hyphens, and brand impersonation.
"""

import re
from urllib.parse import urlparse
from typing import Dict, Any

# Suspicious free/abused TLDs
SUSPICIOUS_TLDS = {".tk", ".ga", ".ml", ".cf", ".gq"}

# Known brand names and their common leet-speak substitution patterns
BRAND_PATTERNS = [
    ("paypal",   re.compile(r"p[a4]yp[a4]l", re.IGNORECASE)),
    ("google",   re.compile(r"g[o0][o0]gl[e3]", re.IGNORECASE)),
    ("amazon",   re.compile(r"[a4]m[a4]z[o0]n", re.IGNORECASE)),
    ("apple",    re.compile(r"[a4]ppl[e3]", re.IGNORECASE)),
    ("microsoft",re.compile(r"m[i1]cr[o0]s[o0]ft", re.IGNORECASE)),
    ("facebook", re.compile(r"f[a4]c[e3]b[o0][o0]k", re.IGNORECASE)),
    ("netflix",  re.compile(r"n[e3]tfl[i1]x", re.IGNORECASE)),
    ("instagram",re.compile(r"[i1]nst[a4]gr[a4]m", re.IGNORECASE)),
    ("twitter",  re.compile(r"tw[i1]tt[e3]r", re.IGNORECASE)),
    ("linkedin", re.compile(r"l[i1]nk[e3]d[i1]n", re.IGNORECASE)),
]


def check_domain(url: str) -> Dict[str, Any]:
    """
    Analyze domain for suspicious characteristics.

    Returns a dict with:
        flagged (bool)
        score (int)
        risk_label (str): Low / Medium / High / Clean
        flags (list[str]): human-readable reasons
    """
    result: Dict[str, Any] = {
        "flagged": False,
        "score": 0,
        "risk_label": "Clean",
        "flags": [],
    }

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
    except Exception:
        result["flags"].append("Could not parse domain from URL.")
        return result

    # Extract TLD
    parts = hostname.lower().split(".")
    if len(parts) >= 2:
        tld = "." + parts[-1]
        if tld in SUSPICIOUS_TLDS:
            result["flagged"] = True
            result["score"] += 10
            result["flags"].append(f"Suspicious TLD detected: {tld}")

    # Excessive hyphens in registered domain label
    registered_label = parts[-2] if len(parts) >= 2 else hostname
    hyphen_count = registered_label.count("-")
    if hyphen_count >= 3:
        result["flagged"] = True
        result["score"] += 10
        result["flags"].append(
            f"Excessive hyphens in domain label '{registered_label}' ({hyphen_count} hyphens)."
        )

    # Brand impersonation via leet-speak substitutions
    for brand_name, pattern in BRAND_PATTERNS:
        if pattern.search(hostname) and brand_name not in hostname.lower():
            result["flagged"] = True
            result["score"] += 20
            result["flags"].append(
                f"Possible brand impersonation of '{brand_name}' detected in domain."
            )
            break  # only flag once per domain

    # Assign risk label
    s = result["score"]
    if s == 0:
        result["risk_label"] = "Clean"
    elif s <= 10:
        result["risk_label"] = "Low"
    elif s <= 20:
        result["risk_label"] = "Medium"
    else:
        result["risk_label"] = "High"

    return result

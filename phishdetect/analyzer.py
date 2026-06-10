"""
Analysis engine — orchestrates all checks and scoring (FR-2 to FR-11).
"""

from typing import Dict, Any

from phishdetect.checks.domain import check_domain
from phishdetect.checks.ip_check import check_ip
from phishdetect.checks.length import check_length
from phishdetect.checks.redirects import check_redirects
from phishdetect.checks.obfuscation import check_obfuscation
from phishdetect.checks.suspicious_chars import check_suspicious_chars
from phishdetect.checks.subdomains import check_subdomains
from phishdetect.checks.blacklist import check_blacklist, skip_blacklist
from phishdetect.checks.ssl_check import check_ssl, skip_ssl
from phishdetect.scorer import compute_score


def analyze_url(
    url: str,
    offline: bool = False,
    skip_redirects: bool = False,
) -> Dict[str, Any]:
    """
    Run all analysis checks against a normalized URL.

    Returns a full analysis result dict.
    """
    checks: Dict[str, Any] = {}

    # --- Local checks (always run) ---
    checks["domain"] = check_domain(url)
    checks["ip_based"] = check_ip(url)
    checks["url_length"] = check_length(url)
    checks["obfuscation"] = check_obfuscation(url)
    checks["suspicious_chars"] = check_suspicious_chars(url)
    checks["subdomains"] = check_subdomains(url)

    # --- Network checks (skipped in offline mode) ---
    if offline:
        checks["redirects"] = _skipped_check("skipped (offline mode)")
        checks["blacklist"] = skip_blacklist()
        checks["ssl"] = skip_ssl()
    else:
        if skip_redirects:
            checks["redirects"] = _skipped_check("skipped (--skip-redirects flag)")
        else:
            checks["redirects"] = check_redirects(url)

        checks["blacklist"] = check_blacklist(url)
        checks["ssl"] = check_ssl(url)

    # --- Score ---
    scoring = compute_score(checks)

    return {
        "url": url,
        "risk_score": scoring["risk_score"],
        "classification": scoring["classification"],
        "checks": checks,
        "offline": offline,
    }


def _skipped_check(reason: str) -> Dict[str, Any]:
    return {
        "flagged": False,
        "score": 0,
        "status": "skipped",
        "detail": reason,
    }

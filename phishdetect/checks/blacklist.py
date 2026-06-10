"""
Blacklist / threat intelligence verification (FR-9).
Checks URL against Google Safe Browsing, PhishTank, OpenPhish, URLHaus.
"""

import os
import json
from typing import Dict, Any

SCORE_PER_SOURCE = 50

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


# ── helpers ──────────────────────────────────────────────────────────────────

def _check_google_safe_browsing(url: str, api_key: str) -> str:
    """Returns: Malicious / Clean / Unavailable"""
    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    payload = {
        "client": {"clientId": "phishdetect-cli", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE", "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        resp = requests.post(
            endpoint,
            params={"key": api_key},
            json=payload,
            timeout=10,
        )
        if resp.status_code in (401, 403):
            return "Unavailable"
        resp.raise_for_status()
        data = resp.json()
        return "Malicious" if data.get("matches") else "Clean"
    except Exception:
        return "Unavailable"


def _check_phishtank(url: str, api_key: str) -> str:
    """Returns: Malicious / Clean / Unavailable"""
    endpoint = "https://checkurl.phishtank.com/checkurl/"
    try:
        data: Dict[str, str] = {"url": url, "format": "json"}
        if api_key:
            data["app_key"] = api_key
        resp = requests.post(endpoint, data=data, timeout=10)
        if resp.status_code in (401, 403):
            return "Unavailable"
        resp.raise_for_status()
        result = resp.json()
        in_database = result.get("results", {}).get("in_database", False)
        is_phishing = result.get("results", {}).get("valid", False)
        if in_database and is_phishing:
            return "Malicious"
        return "Clean"
    except Exception:
        return "Unavailable"


def _check_openphish(url: str) -> str:
    """
    OpenPhish provides a plain-text feed. We download it and check membership.
    Returns: Malicious / Clean / Unavailable
    """
    feed_url = "https://openphish.com/feed.txt"
    try:
        resp = requests.get(feed_url, timeout=10)
        resp.raise_for_status()
        urls_in_feed = set(resp.text.strip().splitlines())
        # Normalize comparison
        return "Malicious" if url in urls_in_feed else "Clean"
    except Exception:
        return "Unavailable"


def _check_urlhaus(url: str) -> str:
    """
    URLHaus lookup API.
    Returns: Malicious / Clean / Unavailable
    """
    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
    try:
        resp = requests.post(endpoint, data={"url": url}, timeout=10)
        resp.raise_for_status()
        data = resp.json()
        query_status = data.get("query_status", "")
        if query_status == "is_listed":
            return "Malicious"
        if query_status == "no_results":
            return "Clean"
        return "Unavailable"
    except Exception:
        return "Unavailable"


# ── main check ───────────────────────────────────────────────────────────────

def check_blacklist(url: str) -> Dict[str, Any]:
    """
    Query all blacklist sources and aggregate results.

    Returns a dict with:
        flagged (bool)
        score (int)
        sources (dict): per-source results
        detail (str)
    """
    result: Dict[str, Any] = {
        "flagged": False,
        "score": 0,
        "sources": {
            "google_safe_browsing": "Unavailable",
            "phishtank": "Unavailable",
            "openphish": "Unavailable",
            "urlhaus": "Unavailable",
        },
        "detail": "",
    }

    if not REQUESTS_AVAILABLE:
        result["detail"] = "requests library not available; blacklist checks skipped."
        return result

    # Read API keys from environment variables
    gsb_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "")
    pt_key = os.environ.get("PHISHTANK_API_KEY", "")

    # Run checks
    if gsb_key:
        result["sources"]["google_safe_browsing"] = _check_google_safe_browsing(url, gsb_key)
    else:
        result["sources"]["google_safe_browsing"] = "Unavailable"

    result["sources"]["phishtank"] = _check_phishtank(url, pt_key)
    result["sources"]["openphish"] = _check_openphish(url)
    result["sources"]["urlhaus"] = _check_urlhaus(url)

    # Score: +50 per source that says Malicious
    malicious_sources = [
        src for src, status in result["sources"].items()
        if status == "Malicious"
    ]
    if malicious_sources:
        result["flagged"] = True
        result["score"] = len(malicious_sources) * SCORE_PER_SOURCE

    # Build detail string
    lines = [f"  {src}: {status}" for src, status in result["sources"].items()]
    result["detail"] = "Blacklist results:\n" + "\n".join(lines)

    return result


def skip_blacklist() -> Dict[str, Any]:
    """Return a skipped result for offline mode."""
    return {
        "flagged": False,
        "score": 0,
        "sources": {
            "google_safe_browsing": "Skipped",
            "phishtank": "Skipped",
            "openphish": "Skipped",
            "urlhaus": "Skipped",
        },
        "detail": "Blacklist checks skipped (offline mode).",
        "status": "skipped",
    }

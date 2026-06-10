"""
Redirect chain analysis (FR-5).
Follows HTTP redirects and counts hops.
"""

from typing import Dict, Any, List

MAX_HOPS = 20
PER_HOP_TIMEOUT = 10  # seconds

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


def check_redirects(url: str) -> Dict[str, Any]:
    """
    Follow redirect chain and assess risk.

    Returns a dict with:
        flagged (bool)
        hops (int)
        chain (list[str])
        risk_level (str): Low / Medium / High
        score (int)
        status (str): completed / skipped / inconclusive
        detail (str)
    """
    result: Dict[str, Any] = {
        "flagged": False,
        "hops": 0,
        "chain": [url],
        "risk_level": "Low",
        "score": 0,
        "status": "completed",
        "detail": "",
    }

    if not REQUESTS_AVAILABLE:
        result["status"] = "inconclusive"
        result["detail"] = "requests library not available for redirect analysis."
        return result

    chain: List[str] = [url]
    seen_urls = {url}

    try:
        session = requests.Session()
        current_url = url

        for hop in range(MAX_HOPS):
            try:
                resp = session.head(
                    current_url,
                    allow_redirects=False,
                    timeout=PER_HOP_TIMEOUT,
                    headers={"User-Agent": "PhishDetect-CLI/1.0"},
                )
            except requests.exceptions.Timeout:
                result["status"] = "inconclusive"
                result["detail"] = (
                    f"Redirect analysis timed out after {PER_HOP_TIMEOUT}s at hop {hop + 1}."
                )
                result["hops"] = hop
                result["chain"] = chain
                return result
            except requests.exceptions.RequestException as e:
                result["status"] = "inconclusive"
                result["detail"] = f"Network error during redirect analysis: {e}"
                result["hops"] = hop
                result["chain"] = chain
                return result

            # Not a redirect — we're done
            if resp.status_code not in (301, 302, 303, 307, 308):
                break

            next_url = resp.headers.get("Location", "")
            if not next_url:
                break

            # Resolve relative redirects
            if next_url.startswith("/"):
                from urllib.parse import urlparse
                parsed = urlparse(current_url)
                next_url = f"{parsed.scheme}://{parsed.netloc}{next_url}"

            # Circular redirect detection
            if next_url in seen_urls:
                result["status"] = "inconclusive"
                result["detail"] = f"Circular redirect detected: {next_url} seen more than once."
                result["hops"] = hop + 1
                result["chain"] = chain
                return result

            seen_urls.add(next_url)
            chain.append(next_url)
            current_url = next_url

        else:
            # Hit MAX_HOPS without terminating
            result["status"] = "completed"
            result["detail"] = f"Maximum redirect limit of {MAX_HOPS} hops reached."
            result["flagged"] = True
            result["risk_level"] = "High"
            result["score"] = 30
            result["hops"] = MAX_HOPS
            result["chain"] = chain
            return result

    except Exception as e:
        result["status"] = "inconclusive"
        result["detail"] = f"Unexpected error during redirect analysis: {e}"
        result["chain"] = chain
        return result

    hops = len(chain) - 1
    result["hops"] = hops
    result["chain"] = chain

    if hops <= 2:
        result["risk_level"] = "Low"
        result["score"] = 0
        result["flagged"] = False
    elif hops <= 5:
        result["risk_level"] = "Medium"
        result["score"] = 10
        result["flagged"] = True
    else:
        result["risk_level"] = "High"
        result["score"] = 30
        result["flagged"] = True

    result["detail"] = (
        f"{hops} redirect(s) detected ({result['risk_level']} risk). "
        f"Chain: {' → '.join(chain)}"
    )
    return result

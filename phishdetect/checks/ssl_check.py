"""
SSL/TLS certificate validation (FR-10).
"""

import ssl
import socket
import datetime
from urllib.parse import urlparse
from typing import Dict, Any

SCORE_PER_ANOMALY = 15


def check_ssl(url: str) -> Dict[str, Any]:
    """
    Inspect TLS certificate for the given HTTPS URL.

    Returns a dict with:
        flagged (bool)
        score (int)
        anomalies (list[str])
        detail (str)
        status (str): completed / skipped / inconclusive
    """
    result: Dict[str, Any] = {
        "flagged": False,
        "score": 0,
        "anomalies": [],
        "detail": "",
        "status": "completed",
    }

    try:
        parsed = urlparse(url)
    except Exception:
        result["status"] = "inconclusive"
        result["detail"] = "Could not parse URL for SSL check."
        return result

    # Skip non-HTTPS
    if parsed.scheme != "https":
        result["status"] = "skipped"
        result["detail"] = "SSL check not applicable (URL does not use HTTPS)."
        return result

    hostname = parsed.hostname or ""
    port = parsed.port or 443

    try:
        context = ssl.create_default_context()
        # We want to inspect even bad certs, so disable verification temporarily
        # but capture the cert details
        context_no_verify = ssl.create_default_context()
        context_no_verify.check_hostname = False
        context_no_verify.verify_mode = ssl.CERT_NONE

        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context_no_verify.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cert_binary = ssock.getpeercert(binary_form=True)

    except socket.timeout:
        result["status"] = "inconclusive"
        result["detail"] = f"SSL check timed out connecting to {hostname}:{port}."
        return result
    except (socket.error, ssl.SSLError, OSError) as e:
        result["status"] = "inconclusive"
        result["detail"] = f"SSL check failed: {e}"
        return result

    anomalies = []

    if cert:
        # 1. Check expiration
        not_after_str = cert.get("notAfter", "")
        if not_after_str:
            try:
                not_after = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                if not_after < datetime.datetime.utcnow():
                    anomalies.append("expired_certificate")
            except ValueError:
                pass

        # 2. Check self-signed (issuer == subject)
        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        if issuer and subject and issuer == subject:
            anomalies.append("self_signed_certificate")

        # 3. Check hostname mismatch
        if not _hostname_matches_cert(hostname, cert):
            anomalies.append("hostname_mismatch")

    if anomalies:
        result["flagged"] = True
        result["score"] = len(anomalies) * SCORE_PER_ANOMALY
        result["anomalies"] = anomalies
        result["detail"] = f"SSL/TLS anomalies detected: {', '.join(anomalies)}."
    else:
        result["detail"] = "SSL/TLS certificate appears valid."

    return result


def _hostname_matches_cert(hostname: str, cert: dict) -> bool:
    """
    Check if hostname matches the certificate's SANs or CN.
    Uses basic wildcard matching per RFC 6125.
    """
    # Check Subject Alternative Names first
    san_list = [
        name for kind, name in cert.get("subjectAltName", [])
        if kind.lower() == "dns"
    ]

    if san_list:
        for san in san_list:
            if _wildcard_match(hostname, san):
                return True
        return False

    # Fall back to CN
    subject = dict(x[0] for x in cert.get("subject", []))
    cn = subject.get("commonName", "")
    return _wildcard_match(hostname, cn)


def _wildcard_match(hostname: str, pattern: str) -> bool:
    """Simple wildcard match: *.example.com matches sub.example.com."""
    hostname = hostname.lower()
    pattern = pattern.lower()

    if pattern.startswith("*."):
        suffix = pattern[1:]  # .example.com
        return hostname.endswith(suffix) and "." in hostname[: -len(suffix)]

    return hostname == pattern


def skip_ssl() -> Dict[str, Any]:
    """Return a skipped result for offline mode."""
    return {
        "flagged": False,
        "score": 0,
        "anomalies": [],
        "detail": "SSL check skipped (offline mode).",
        "status": "skipped",
    }

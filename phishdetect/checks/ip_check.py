"""
IP-based URL detection (FR-3).
Detects IPv4, IPv6, and encoded IP addresses used as URL hosts.
"""

import re
import socket
from urllib.parse import urlparse
from typing import Dict, Any

# Matches standard dotted-decimal IPv4
IPV4_PATTERN = re.compile(
    r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$"
)

# Matches hex-encoded IPv4 e.g. 0xC0A80132
HEX_IPV4_PATTERN = re.compile(r"^0x[0-9a-fA-F]{1,8}$")

# Matches pure decimal integer IPv4 e.g. 3232235520
DECIMAL_IPV4_PATTERN = re.compile(r"^\d{8,10}$")

# Matches octal IPv4 e.g. 0300.0250.0001.0062
OCTAL_IPV4_PATTERN = re.compile(r"^0\d+(\.\d+)*$")

SCORE = 25


def check_ip(url: str) -> Dict[str, Any]:
    """
    Detect if URL uses an IP address as host.

    Returns a dict with:
        flagged (bool)
        score (int)
        ip_type (str): ipv4 / ipv6 / encoded_ipv4 / none
        detail (str)
    """
    result: Dict[str, Any] = {
        "flagged": False,
        "score": 0,
        "ip_type": "none",
        "detail": "No IP address detected in URL host.",
    }

    try:
        parsed = urlparse(url)
        host = parsed.hostname or ""
    except Exception:
        result["detail"] = "Could not parse host from URL."
        return result

    if not host:
        result["detail"] = "No host found in URL."
        return result

    # Check IPv6 (urlparse strips brackets)
    if ":" in host:
        try:
            socket.inet_pton(socket.AF_INET6, host)
            result.update({
                "flagged": True,
                "score": SCORE,
                "ip_type": "ipv6",
                "detail": f"URL uses an IPv6 address as host: [{host}]",
            })
            return result
        except (socket.error, OSError):
            pass

    # Check standard dotted-decimal IPv4
    m = IPV4_PATTERN.match(host)
    if m:
        octets = [int(m.group(i)) for i in range(1, 5)]
        if all(0 <= o <= 255 for o in octets):
            result.update({
                "flagged": True,
                "score": SCORE,
                "ip_type": "ipv4",
                "detail": f"URL uses an IPv4 address as host: {host}",
            })
            return result

    # Check hex-encoded IPv4
    if HEX_IPV4_PATTERN.match(host):
        result.update({
            "flagged": True,
            "score": SCORE,
            "ip_type": "encoded_ipv4",
            "detail": f"URL uses a hex-encoded IPv4 address as host: {host}",
        })
        return result

    # Check pure decimal integer IPv4
    if DECIMAL_IPV4_PATTERN.match(host):
        val = int(host)
        if 0 <= val <= 0xFFFFFFFF:
            result.update({
                "flagged": True,
                "score": SCORE,
                "ip_type": "encoded_ipv4",
                "detail": f"URL uses a decimal-encoded IPv4 address as host: {host}",
            })
            return result

    # Check octal IPv4
    if OCTAL_IPV4_PATTERN.match(host):
        result.update({
            "flagged": True,
            "score": SCORE,
            "ip_type": "encoded_ipv4",
            "detail": f"URL uses an octal-encoded IPv4 address as host: {host}",
        })
        return result

    return result

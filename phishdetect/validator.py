"""
URL validation and normalization (FR-1).
"""

import re
from urllib.parse import urlparse
from typing import Tuple, Optional

MAX_URL_LENGTH = 2048


def validate_and_normalize(raw_url: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Normalize and validate a raw URL string.

    Returns:
        (normalized_url, None)  on success
        (None, error_message)   on failure
    """
    if not raw_url or not raw_url.strip():
        return None, "A URL argument is required."

    url = raw_url.strip()

    # Prepend https:// if no scheme present
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    # Check length after normalization
    if len(url) > MAX_URL_LENGTH:
        return None, (
            f"URL exceeds the maximum allowed length of {MAX_URL_LENGTH} characters "
            f"(got {len(url)})."
        )

    # Validate hostname
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
    except Exception:
        return None, "URL could not be parsed."

    if not _is_valid_hostname(hostname):
        return None, (
            f"Invalid or missing hostname in URL '{url}'. "
            "A hostname must contain at least one label and a top-level domain (e.g., example.com)."
        )

    return url, None


def _is_valid_hostname(hostname: str) -> bool:
    """Return True if hostname looks like a real domain or IP."""
    if not hostname:
        return False
    # Accept if it looks like an IP address
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
        return True
    # Accept IPv6 (urlparse strips brackets)
    if ":" in hostname:
        return True
    # Must have at least one dot (label.tld)
    if "." not in hostname:
        return False
    parts = hostname.split(".")
    # Each label must be non-empty
    return all(p for p in parts)

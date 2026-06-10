"""
Report generation (FR-12, FR-13).
Handles human-readable terminal output and JSON output.
"""

import json
import sys
from typing import Dict, Any


# Classification → color code for terminal
CLASSIFICATION_COLORS = {
    "Safe":        "\033[92m",   # green
    "Low Risk":    "\033[94m",   # blue
    "Medium Risk": "\033[93m",   # yellow
    "High Risk":   "\033[91m",   # red
    "Critical":    "\033[95m",   # magenta
}
RESET = "\033[0m"
BOLD  = "\033[1m"


def _color(text: str, code: str) -> str:
    """Apply ANSI color if stdout is a terminal."""
    if sys.stdout.isatty():
        return f"{code}{text}{RESET}"
    return text


# ── Human-readable report ─────────────────────────────────────────────────────

def print_report(result: Dict[str, Any], verbose: bool = False) -> None:
    """Print a human-readable phishing analysis report."""
    url            = result["url"]
    risk_score     = result["risk_score"]
    classification = result["classification"]
    checks         = result["checks"]
    offline        = result.get("offline", False)

    color = CLASSIFICATION_COLORS.get(classification, "")

    print()
    print("=" * 50)
    print(_color(f"{'PHISHING ANALYSIS REPORT':^50}", BOLD))
    print("=" * 50)
    print(f"  URL            : {url}")
    print(f"  Risk Score     : {risk_score}/100")
    print(f"  Classification : {_color(classification.upper(), color)}")
    if offline:
        print("  Mode           : OFFLINE (network checks skipped)")
    print("-" * 50)

    # Collect flagged indicators
    indicators = _collect_indicators(checks)

    if indicators:
        print("  Indicators Found:")
        for label, detail in indicators:
            print(f"    \u2713 {label}")
            if verbose and detail:
                for line in detail.splitlines():
                    print(f"        {line}")
    else:
        print("  Indicators Found: None")

    if verbose:
        print()
        print("  Detailed Check Results:")
        _print_verbose(checks)

    print("=" * 50)
    print()


def _collect_indicators(checks: Dict[str, Any]):
    """Return list of (label, detail) for all flagged checks."""
    indicators = []

    # Domain
    d = checks.get("domain", {})
    if d.get("flagged"):
        for flag in d.get("flags", []):
            indicators.append(("Domain: " + flag, ""))

    # IP-based
    ip = checks.get("ip_based", {})
    if ip.get("flagged"):
        indicators.append(("IP-Based URL", ip.get("detail", "")))

    # URL length
    ln = checks.get("url_length", {})
    if ln.get("risk_level") in ("Medium", "High"):
        indicators.append((
            f"URL Length ({ln.get('length')} chars — {ln.get('risk_level')} Risk)",
            ln.get("detail", ""),
        ))

    # Obfuscation
    ob = checks.get("obfuscation", {})
    if ob.get("flagged"):
        indicators.append(("URL Obfuscation Detected", ob.get("detail", "")))

    # Suspicious chars
    sc = checks.get("suspicious_chars", {})
    if sc.get("flagged"):
        indicators.append(("Suspicious Characters", sc.get("detail", "")))

    # Subdomains
    sd = checks.get("subdomains", {})
    if sd.get("flagged"):
        indicators.append(("Subdomain Abuse", sd.get("detail", "")))

    # Redirects
    rd = checks.get("redirects", {})
    if rd.get("flagged"):
        indicators.append((
            f"Redirect Chain ({rd.get('hops', 0)} hops — {rd.get('risk_level', '')} Risk)",
            rd.get("detail", ""),
        ))

    # Blacklist
    bl = checks.get("blacklist", {})
    if bl.get("flagged"):
        malicious = [
            src for src, status in bl.get("sources", {}).items()
            if status == "Malicious"
        ]
        indicators.append(("Blacklisted", f"Listed by: {', '.join(malicious)}"))

    # SSL
    ssl_r = checks.get("ssl", {})
    if ssl_r.get("flagged"):
        indicators.append(("SSL/TLS Anomaly", ssl_r.get("detail", "")))

    return indicators


def _print_verbose(checks: Dict[str, Any]) -> None:
    """Print full detail for every check."""
    check_labels = {
        "domain":          "Domain Analysis",
        "ip_based":        "IP-Based URL",
        "url_length":      "URL Length",
        "obfuscation":     "Obfuscation",
        "suspicious_chars":"Suspicious Chars",
        "subdomains":      "Subdomain Abuse",
        "redirects":       "Redirect Chain",
        "blacklist":       "Blacklist Check",
        "ssl":             "SSL/TLS",
    }

    for key, label in check_labels.items():
        check = checks.get(key, {})
        score = check.get("score", 0)
        flagged = check.get("flagged", False)
        status = check.get("status", "completed")
        detail = check.get("detail", "")

        flag_str = "\u2713 FLAGGED" if flagged else "  clean"
        if status == "skipped":
            flag_str = "  skipped"
        elif status == "inconclusive":
            flag_str = "  inconclusive"

        print(f"    [{flag_str:14s}] {label:22s} +{score:3d} pts")

        if detail:
            for line in detail.splitlines():
                print(f"                       {line}")

        # Special: blacklist sources
        if key == "blacklist" and "sources" in check:
            for src, st in check["sources"].items():
                print(f"                         {src}: {st}")

        # Special: redirect chain
        if key == "redirects" and "chain" in check and len(check["chain"]) > 1:
            chain = check["chain"]
            print(f"                       Chain: {' → '.join(chain)}")


# ── JSON report ───────────────────────────────────────────────────────────────

def print_json_report(result: Dict[str, Any]) -> None:
    """Print analysis result as a JSON document to stdout."""
    output = _build_json_output(result)
    print(json.dumps(output, indent=2))


def _build_json_output(result: Dict[str, Any]) -> Dict[str, Any]:
    """Build the canonical JSON output structure."""
    checks = result["checks"]

    def _status(check):
        s = check.get("status", "completed")
        if s == "skipped":
            return "skipped"
        if s == "inconclusive":
            return "inconclusive"
        return None

    def _entry(check, extra=None):
        base = {
            "flagged": check.get("flagged", False),
            "score": check.get("score", 0),
        }
        st = _status(check)
        if st:
            base["status"] = st
        if extra:
            base.update(extra)
        return base

    bl = checks.get("blacklist", {})
    rd = checks.get("redirects", {})
    ln = checks.get("url_length", {})
    ssl_r = checks.get("ssl", {})

    json_checks = {
        "ip_based": _entry(checks.get("ip_based", {}), {
            "ip_type": checks.get("ip_based", {}).get("ip_type", "none"),
        }),
        "blacklisted": _entry(bl, {
            "sources": bl.get("sources", {}),
        }),
        "redirects": _entry(rd, {
            "hops": rd.get("hops", 0),
            "chain": rd.get("chain", []),
            "risk_level": rd.get("risk_level", "Low"),
        }),
        "url_length": _entry(ln, {
            "length": ln.get("length", 0),
            "risk_level": ln.get("risk_level", "Low"),
        }),
        "suspicious_tld": {
            "flagged": checks.get("domain", {}).get("flagged", False),
            "score": checks.get("domain", {}).get("score", 0),
            "flags": checks.get("domain", {}).get("flags", []),
            "risk_label": checks.get("domain", {}).get("risk_label", "Clean"),
        },
        "obfuscation_detected": _entry(checks.get("obfuscation", {}), {
            "techniques": checks.get("obfuscation", {}).get("techniques", []),
        }),
        "suspicious_chars": _entry(checks.get("suspicious_chars", {}), {
            "patterns": checks.get("suspicious_chars", {}).get("patterns", []),
        }),
        "subdomain_abuse": _entry(checks.get("subdomains", {}), {
            "subdomain_count": checks.get("subdomains", {}).get("subdomain_count", 0),
            "abuse_types": checks.get("subdomains", {}).get("abuse_types", []),
        }),
        "ssl_valid": {
            "flagged": ssl_r.get("flagged", False),
            "score": ssl_r.get("score", 0),
            "anomalies": ssl_r.get("anomalies", []),
            "status": ssl_r.get("status", "completed"),
        },
    }

    return {
        "url": result["url"],
        "risk_score": result["risk_score"],
        "classification": result["classification"],
        "checks": json_checks,
    }


# ── Batch summary ─────────────────────────────────────────────────────────────

def print_batch_summary(results: list, verbose: bool = False) -> None:
    """Print a summary report for batch scans."""
    total = len(results)
    counts = {"Safe": 0, "Low Risk": 0, "Medium Risk": 0, "High Risk": 0, "Critical": 0}
    highest = None

    for r in results:
        if "error" in r:
            continue
        c = r.get("classification", "Safe")
        counts[c] = counts.get(c, 0) + 1
        if highest is None or r["risk_score"] > highest["risk_score"]:
            highest = r

    print()
    print("=" * 50)
    print(_color(f"{'BATCH SCAN SUMMARY':^50}", BOLD))
    print("=" * 50)
    print(f"  Total URLs scanned : {total}")
    print(f"  Safe               : {counts.get('Safe', 0)}")
    print(f"  Low Risk           : {counts.get('Low Risk', 0)}")
    print(f"  Medium Risk        : {counts.get('Medium Risk', 0)}")
    print(f"  High Risk          : {counts.get('High Risk', 0)}")
    print(f"  Critical           : {counts.get('Critical', 0)}")
    if highest:
        c = highest["classification"]
        color = CLASSIFICATION_COLORS.get(c, "")
        print(f"  Highest Risk URL   : {highest['url']}")
        print(f"  Classification     : {_color(c.upper(), color)} ({highest['risk_score']}/100)")
    print("=" * 50)
    print()

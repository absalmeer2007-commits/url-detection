"""
CLI interface for PhishDetect - argument parsing and command dispatch.
"""

import argparse
import sys

from phishdetect.validator import validate_and_normalize
from phishdetect.analyzer import analyze_url
from phishdetect.reporter import print_report, print_json_report
from phishdetect.batch import process_batch


def main() -> int:
    args = sys.argv[1:]

    # --- Batch scan mode: first arg is 'scan' ---
    if args and args[0] == "scan":
        parser = argparse.ArgumentParser(prog="phishdetect scan")
        parser.add_argument("file", help="Path to file containing URLs (one per line)")
        parser.add_argument("--json", action="store_true", help="Output results as JSON")
        parser.add_argument("--verbose", action="store_true", help="Show all check details")
        parser.add_argument("--offline", action="store_true", help="Skip all network checks")
        parser.add_argument("--skip-redirects", action="store_true", dest="skip_redirects",
                            help="Skip redirect analysis")
        parsed = parser.parse_args(args[1:])
        return process_batch(
            filepath=parsed.file,
            verbose=parsed.verbose,
            as_json=parsed.json,
            offline=parsed.offline,
            skip_redirects=parsed.skip_redirects,
        )

    # --- Single URL scan mode ---
    parser = argparse.ArgumentParser(
        prog="phishdetect",
        description="PhishDetect CLI - Phishing URL Detection Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python phishdetect.py https://example.com
  python phishdetect.py https://example.com --verbose
  python phishdetect.py https://example.com --json
  python phishdetect.py https://example.com --offline
  python phishdetect.py https://example.com --skip-redirects
  python phishdetect.py scan urls.txt
        """,
    )
    parser.add_argument("url", nargs="?", help="URL to analyze")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--verbose", action="store_true", help="Show all check details")
    parser.add_argument("--offline", action="store_true", help="Skip all network checks")
    parser.add_argument("--skip-redirects", action="store_true", dest="skip_redirects",
                        help="Skip redirect analysis")

    parsed = parser.parse_args(args)

    if not parsed.url:
        parser.print_usage(sys.stderr)
        print("\nError: A URL argument is required.", file=sys.stderr)
        return 1

    # Validate and normalize
    normalized, error = validate_and_normalize(parsed.url)
    if error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    # Run analysis
    result = analyze_url(
        url=normalized,
        offline=parsed.offline,
        skip_redirects=parsed.skip_redirects,
    )

    # Output report
    if parsed.json:
        print_json_report(result)
    else:
        print_report(result, verbose=parsed.verbose)

    return 0

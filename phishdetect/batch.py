"""
Batch URL scanning (FR-14).
Processes a file of URLs sequentially and exports results.
"""

import json
import sys
import os
from typing import List, Dict, Any

from phishdetect.validator import validate_and_normalize
from phishdetect.analyzer import analyze_url
from phishdetect.reporter import print_report, print_json_report, print_batch_summary

MAX_URLS = 10_000
OUTPUT_FILE = "phishdetect_batch_results.json"


def process_batch(
    filepath: str,
    verbose: bool = False,
    as_json: bool = False,
    offline: bool = False,
    skip_redirects: bool = False,
) -> int:
    """
    Read URLs from file, analyze each, print results, and export JSON.

    Returns:
        0 on success, 1 on error.
    """
    # Read file
    if not os.path.exists(filepath):
        print(f"Error: File not found: {filepath}", file=sys.stderr)
        return 1

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            raw_lines = f.readlines()
    except OSError as e:
        print(f"Error reading file '{filepath}': {e}", file=sys.stderr)
        return 1

    # Filter blank lines
    urls_raw = [line.strip() for line in raw_lines if line.strip()]

    if len(urls_raw) > MAX_URLS:
        print(
            f"Error: File contains {len(urls_raw)} URLs which exceeds the maximum "
            f"supported count of {MAX_URLS}.",
            file=sys.stderr,
        )
        return 1

    print(f"\nStarting batch scan of {len(urls_raw)} URLs...\n", file=sys.stderr)

    results: List[Dict[str, Any]] = []

    for i, raw_url in enumerate(urls_raw, 1):
        print(f"[{i}/{len(urls_raw)}] Scanning: {raw_url}", file=sys.stderr)

        # Validate
        normalized, error = validate_and_normalize(raw_url)
        if error:
            record = {
                "url": raw_url,
                "error": error,
                "risk_score": 0,
                "classification": "Invalid",
            }
            results.append(record)
            print(f"  Skipped: {error}", file=sys.stderr)
            continue

        # Analyze
        result = analyze_url(
            url=normalized,
            offline=offline,
            skip_redirects=skip_redirects,
        )
        results.append(result)

        # Print individual result
        if as_json:
            print_json_report(result)
        else:
            print_report(result, verbose=verbose)

    # Print summary
    print_batch_summary(results)

    # Export JSON file
    _export_json(results)
    print(f"Results exported to: {OUTPUT_FILE}", file=sys.stderr)

    return 0


def _export_json(results: List[Dict[str, Any]]) -> None:
    """Write batch results to JSON file."""
    from phishdetect.reporter import _build_json_output

    exportable = []
    for r in results:
        if "error" in r:
            exportable.append({
                "url": r["url"],
                "error": r["error"],
                "risk_score": 0,
                "classification": "Invalid",
            })
        else:
            exportable.append(_build_json_output(r))

    try:
        with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
            json.dump(exportable, f, indent=2)
    except OSError as e:
        print(f"Warning: Could not write results file: {e}", file=sys.stderr)

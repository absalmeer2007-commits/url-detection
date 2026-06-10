# Requirements Document

## Introduction

PhishDetect CLI is a command-line security tool that accepts a URL as input, analyzes it for phishing-related indicators, and produces a risk score with a detailed analysis report. The system performs structural URL analysis, domain inspection, redirect tracing, SSL/TLS validation, and blacklist lookups to classify URLs across five risk levels (Safe → Critical). It is designed for use by security analysts, SOC teams, developers, students, and system administrators who need a lightweight, scriptable, and cross-platform phishing detection utility that can be embedded in automated pipelines and CI/CD workflows.

## Glossary

- **PhishDetect_CLI**: The command-line application defined in this document.
- **URL**: A Uniform Resource Locator string provided as input to the tool.
- **URL_Validator**: The component responsible for parsing, normalizing, and structurally validating input URLs.
- **Domain_Analyzer**: The component that inspects domain names for suspicious TLDs, brand impersonation, excessive hyphens, and randomized name patterns.
- **IP_Detector**: The component that identifies IPv4 and IPv6 addresses used directly as URL hosts.
- **Length_Analyzer**: The component that evaluates the character length of a URL against defined risk thresholds.
- **Redirect_Analyzer**: The component that follows HTTP redirect chains and counts the number of hops.
- **Obfuscation_Detector**: The component that detects percent encoding, double encoding, and hexadecimal encoding in URLs.
- **Character_Detector**: The component that identifies suspicious characters and patterns such as the @ symbol, multiple hyphens, excessive dots, and encoded delimiters.
- **Subdomain_Analyzer**: The component that detects subdomain abuse including deep nesting and brand keyword presence.
- **Blacklist_Checker**: The component that queries external threat intelligence feeds to determine whether a URL is listed as malicious.
- **SSL_Validator**: The component that verifies SSL/TLS certificate properties for HTTPS URLs.
- **Risk_Engine**: The component that aggregates scores from all individual checks into a final risk score between 0 and 100.
- **Report_Generator**: The component that formats and outputs analysis results as either a human-readable terminal report or a machine-readable JSON document.
- **Batch_Processor**: The component that reads a file of URLs and runs the full analysis pipeline on each URL sequentially.
- **Risk_Score**: An integer between 0 and 100 representing the aggregated phishing likelihood of a URL.
- **Classification**: A label assigned to a URL based on its Risk_Score: Safe (0–20), Low Risk (21–40), Medium Risk (41–60), High Risk (61–80), or Critical (81–100).
- **Suspicious_TLD**: A top-level domain commonly associated with free or abused registrations, specifically: .tk, .ga, .ml, .cf, and .gq.
- **Redirect_Hop**: A single HTTP redirect encountered while following a URL to its final destination.
- **Offline_Mode**: An operating mode in which the PhishDetect_CLI performs only local checks and skips all network-dependent operations, including DNS resolution, HTTP/HTTPS calls, and external API calls.

---

## Requirements

### Requirement 1: URL Input and Normalization

**User Story:** As a user, I want to provide a URL on the command line and have it automatically validated and normalized, so that I can analyze suspicious links without manual formatting.

#### Acceptance Criteria

1. THE URL_Validator SHALL accept a URL provided as a positional command-line argument to PhishDetect_CLI.
2. WHEN a URL is provided without an `http://` or `https://` scheme prefix, THE URL_Validator SHALL prepend `https://` before processing.
3. IF a URL argument is empty or absent, THEN THE PhishDetect_CLI SHALL display an error message indicating that a URL argument is required and exit with a non-zero status code.
4. IF the URL after normalization does not contain a hostname consisting of at least one label and a top-level domain separated by a dot (e.g., `example.com`), THEN THE URL_Validator SHALL display an error message indicating an invalid or missing hostname, halt analysis, and exit with a non-zero status code.
5. THE URL_Validator SHALL accept URLs between 1 and 2,048 characters in length inclusive, measured after normalization.
6. IF the normalized URL exceeds 2,048 characters in length, THEN THE URL_Validator SHALL display an error message indicating the URL exceeds the maximum allowed length and exit with a non-zero status code.

---

### Requirement 2: Domain Analysis

**User Story:** As a security analyst, I want the tool to analyze the domain portion of a URL for suspicious characteristics, so that I can identify potential brand impersonation and abused TLDs.

#### Acceptance Criteria

1. WHEN the domain of a URL uses a Suspicious_TLD (.tk, .ga, .ml, .cf, or .gq), THE Domain_Analyzer SHALL flag the domain and add 10 points to the Risk_Score.
2. WHEN the domain contains three or more hyphens in the registered domain label, THE Domain_Analyzer SHALL flag the domain for excessive hyphens and add 10 points to the Risk_Score.
3. WHEN the registered domain label contains a sequence of characters that matches a known brand name (e.g., `paypal`, `google`, `amazon`) with one or more alphanumeric character substitutions (e.g., `paypa1`, `g00gle`, `amaz0n`), THE Domain_Analyzer SHALL flag the domain for brand impersonation and add 20 points to the Risk_Score.
4. THE Domain_Analyzer SHALL assign the domain risk label as follows: Low if total domain Risk_Score contribution is 1–10 points, Medium if 11–20 points, High if greater than 20 points; and SHALL include a human-readable reason string for each flag raised.
5. WHEN no suspicious domain characteristics are detected, THE Domain_Analyzer SHALL report the domain as clean with zero risk contribution.

---

### Requirement 3: IP-Based URL Detection

**User Story:** As a security analyst, I want the tool to detect URLs that use raw IP addresses instead of domain names, so that I can identify a common phishing evasion technique.

#### Acceptance Criteria

1. WHEN a URL host is a valid IPv4 address in dotted-decimal notation (four octets, each 0–255), THE IP_Detector SHALL set `result type = ip-based` and `flagged = true` for the check.
2. WHEN a URL host is a valid IPv6 address in bracket notation (e.g., `[2001:db8::1]`), THE IP_Detector SHALL set `result type = ip-based` and `flagged = true` for the check.
3. WHEN a URL host is an IPv4 address represented in hex (e.g., `0xC0A80132`), octal, or pure-decimal integer format, THE IP_Detector SHALL recognize it as an IP-based URL and set `flagged = true`.
4. WHEN an IP-based URL is detected, THE Risk_Engine SHALL add 25 points to the Risk_Score.
5. WHEN no IP address is detected in the URL host, THE IP_Detector SHALL set `flagged = false` and `risk contribution = 0`.
6. IF the URL host field is absent or cannot be parsed, THEN THE IP_Detector SHALL record an error, set the check result to inconclusive, and allow overall analysis to continue.

---

### Requirement 4: URL Length Analysis

**User Story:** As a security analyst, I want the tool to evaluate URL length as a phishing indicator, so that I can flag unusually long URLs that may be hiding malicious destinations.

#### Acceptance Criteria

1. IF the total character length of the normalized URL is fewer than 75 characters, THEN THE Length_Analyzer SHALL assign a Low risk level for this check.
2. IF the total character length of the normalized URL is between 75 and 150 characters inclusive, THEN THE Length_Analyzer SHALL assign a Medium risk level for this check.
3. IF the total character length of the normalized URL is greater than 150 characters, THEN THE Length_Analyzer SHALL assign a High risk level for this check.
4. THE Length_Analyzer SHALL report the exact character count of the normalized URL in both the human-readable report and the JSON output.

---

### Requirement 5: Redirect Chain Analysis

**User Story:** As a security analyst, I want the tool to follow and count HTTP redirects, so that I can detect chains of redirects commonly used to obscure phishing destinations.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Redirect_Analyzer SHALL send an HTTP HEAD request and follow all redirect responses up to a maximum of 20 Redirect_Hops, applying a per-hop timeout of 10 seconds.
2. WHEN the number of Redirect_Hops followed is between 0 and 2 inclusive, THE Redirect_Analyzer SHALL assign a Low risk level for this check.
3. WHEN the number of Redirect_Hops followed is between 3 and 5 inclusive, THE Redirect_Analyzer SHALL assign a Medium risk level for this check.
4. WHEN the number of Redirect_Hops followed is greater than 5 and the chain terminates before reaching 20 hops, THE Redirect_Analyzer SHALL assign a High risk level for this check.
5. THE Redirect_Analyzer SHALL record and output the full redirect chain as an ordered list of URLs from the original to the final destination in both the human-readable report and JSON output.
6. IF a network error occurs during redirect analysis — including connection timeout, DNS resolution failure, or a circular redirect (a URL appearing more than once in the chain) — THEN THE Redirect_Analyzer SHALL record the error with a message indicating the specific failure reason, report the check as inconclusive, and allow overall analysis to continue.
7. WHEN the `--skip-redirects` flag is provided, THE Redirect_Analyzer SHALL skip redirect analysis entirely and report the check as skipped.
8. WHEN the Redirect_Analyzer reaches 20 Redirect_Hops without receiving a non-redirect response, THE Redirect_Analyzer SHALL stop following redirects, assign a High risk level for this check, and record the number of hops followed.

---

### Requirement 6: URL Obfuscation Detection

**User Story:** As a security analyst, I want the tool to detect URL encoding techniques, so that I can identify URLs deliberately obfuscated to evade detection.

#### Acceptance Criteria

1. WHEN a URL contains percent-encoded unreserved characters (A–Z, a–z, 0–9, `-`, `_`, `.`, `~`) — encoding that serves no legitimate structural purpose — THE Obfuscation_Detector SHALL flag the URL for percent encoding.
2. WHEN a URL contains double-encoded sequences (e.g., `%252F`, where `%25` is the encoded form of `%`), THE Obfuscation_Detector SHALL flag the URL for double encoding.
3. WHEN a URL contains hexadecimal character sequences in the form `\xNN` or `0xNN` appearing directly in the URL string (outside of standard percent-encoding), THE Obfuscation_Detector SHALL flag the URL for hexadecimal encoding.
4. WHEN any obfuscation technique is detected, THE Risk_Engine SHALL add 10 points to the Risk_Score as a flat, one-time contribution per URL regardless of the number of distinct obfuscation techniques detected.
5. WHEN no obfuscation is detected, THE Obfuscation_Detector SHALL report the check as clean with zero risk contribution.

---

### Requirement 7: Suspicious Character Detection

**User Story:** As a security analyst, I want the tool to detect suspicious characters in URLs, so that I can identify patterns commonly used to deceive users about a URL's true destination.

#### Acceptance Criteria

1. WHEN a URL contains the `@` symbol in the authority component, THE Character_Detector SHALL flag the URL, as characters before `@` are treated as credentials and ignored by browsers, masking the true destination.
2. WHEN a URL contains more than two consecutive hyphens in any domain label, excluding labels prefixed with `xn--` (internationalised domain name labels), THE Character_Detector SHALL flag the URL for multiple hyphens.
3. WHEN a URL path contains more than five dot characters where a dot is not the last dot in the final path segment followed by 2–6 alphanumeric characters (a standard file extension), THE Character_Detector SHALL flag the URL for excessive dots.
4. WHEN a URL contains any of the following encoded delimiter characters — `%40` (`@`), `%2F` (`/`), `%3D` (`=`), `%3A` (`:`), `%3F` (`?`), `%26` (`&`) — appearing within a path segment, query parameter name, or query parameter value (not at a structural separator boundary), THE Character_Detector SHALL flag the URL for encoded delimiters.
5. WHEN any suspicious character pattern is detected, THE Risk_Engine SHALL add 10 points to the Risk_Score per distinct pattern type detected, with multiple pattern types contributing cumulatively and independently.
6. WHEN no suspicious characters are detected, THE Character_Detector SHALL report the check as clean with zero risk contribution.

---

### Requirement 8: Subdomain Abuse Detection

**User Story:** As a security analyst, I want the tool to detect misleading subdomain structures, so that I can identify URLs designed to make a malicious domain appear legitimate.

#### Acceptance Criteria

1. WHEN a URL contains more than 3 subdomain labels (excluding the registered domain and TLD), THE Subdomain_Analyzer SHALL flag the URL for excessive subdomain depth.
2. WHEN any subdomain label, matched case-insensitively as an exact whole-label comparison, contains a known brand keyword from the defined set (including at minimum: `paypal`, `google`, `amazon`, `apple`, `microsoft`), THE Subdomain_Analyzer SHALL flag the URL for brand keyword abuse.
3. WHEN subdomain abuse is detected (either excessive depth, brand keyword abuse, or both), THE Risk_Engine SHALL add 15 points to the Risk_Score as a single flat contribution per URL, regardless of how many abuse types are detected.
4. WHEN no subdomain abuse is detected, THE Subdomain_Analyzer SHALL report the check as clean with zero risk contribution.
5. IF the registered domain or subdomain structure cannot be parsed, THEN THE Subdomain_Analyzer SHALL record an error, mark the check as inconclusive, and allow overall analysis to continue.

---

### Requirement 9: Blacklist Verification

**User Story:** As a security analyst, I want the tool to check URLs against known threat intelligence feeds, so that I can immediately identify URLs that have already been confirmed as malicious.

#### Acceptance Criteria

1. WHEN a URL is submitted for analysis, THE Blacklist_Checker SHALL query the Google Safe Browsing API for the URL.
2. WHEN a URL is submitted for analysis, THE Blacklist_Checker SHALL query the PhishTank API for the URL.
3. WHEN a URL is submitted for analysis, THE Blacklist_Checker SHALL query the OpenPhish feed for the URL.
4. WHEN a URL is submitted for analysis, THE Blacklist_Checker SHALL query the URLHaus feed for the URL.
5. WHEN a URL is listed as malicious by any individual blacklist source, THE Risk_Engine SHALL add 50 points to the Risk_Score per source that classifies the URL as malicious.
6. THE Report_Generator SHALL include the result for each blacklist source in the analysis output using one of four states: Malicious, Clean, Unavailable (query failed), or Skipped (offline mode).
7. IF a blacklist query fails for any reason — including network error, timeout, rate limit, HTTP error, or invalid API key — THEN THE Blacklist_Checker SHALL mark that source as Unavailable, include a failure notice for that source in the analysis output, and continue analysis using results from the remaining sources.
8. WHEN the `--offline` flag is provided, THE Blacklist_Checker SHALL skip all blacklist queries and report each source as Skipped.

---

### Requirement 10: SSL/TLS Certificate Validation

**User Story:** As a security analyst, I want the tool to inspect SSL/TLS certificates for HTTPS URLs, so that I can detect certificate anomalies commonly associated with phishing sites.

#### Acceptance Criteria

1. WHEN a URL uses the HTTPS scheme, THE SSL_Validator SHALL retrieve and inspect the TLS certificate of the host.
2. WHEN the TLS certificate's `notAfter` field is earlier than the current UTC date and time, THE SSL_Validator SHALL flag the certificate as expired.
3. WHEN the TLS certificate's issuer and subject are identical and the certificate is not signed by a trusted CA in the system trust store, THE SSL_Validator SHALL flag the certificate as self-signed.
4. WHEN the URL hostname does not match any value in the certificate's Subject Alternative Names (SANs) or, absent SANs, the Common Name (CN) field — using RFC 6125 matching rules including wildcard labels — THE SSL_Validator SHALL flag the certificate for hostname mismatch.
5. WHEN any SSL/TLS anomaly is detected, THE Risk_Engine SHALL add 15 points to the Risk_Score per distinct anomaly type detected.
6. WHEN a URL uses the HTTP scheme, THE SSL_Validator SHALL skip certificate validation and report the check as not applicable.
7. IF the TLS certificate cannot be retrieved due to a connection error, handshake failure, or timeout, THEN THE SSL_Validator SHALL record the failure, report the check as inconclusive, and allow overall analysis to continue.

---

### Requirement 11: Risk Scoring Engine

**User Story:** As a user, I want the tool to produce a single numeric risk score and a named classification, so that I can quickly assess the overall phishing likelihood of a URL.

#### Acceptance Criteria

1. THE Risk_Engine SHALL compute the Risk_Score as the arithmetic sum of all numeric contributions from individual checks.
2. THE Risk_Engine SHALL clamp the Risk_Score to the range 0–100 inclusive after summation, regardless of the sum of individual contributions.
3. IF the Risk_Score is between 0 and 20 inclusive, THEN THE Risk_Engine SHALL assign the Classification "Safe".
4. IF the Risk_Score is between 21 and 40 inclusive, THEN THE Risk_Engine SHALL assign the Classification "Low Risk".
5. IF the Risk_Score is between 41 and 60 inclusive, THEN THE Risk_Engine SHALL assign the Classification "Medium Risk".
6. IF the Risk_Score is between 61 and 80 inclusive, THEN THE Risk_Engine SHALL assign the Classification "High Risk".
7. IF the Risk_Score is between 81 and 100 inclusive, THEN THE Risk_Engine SHALL assign the Classification "Critical".
8. THE Risk_Engine SHALL produce the same Risk_Score for the same set of check results regardless of the order in which checks are evaluated.
9. WHEN a check returns no numeric contribution (e.g., the check is skipped or inconclusive), THE Risk_Engine SHALL treat that check's contribution as 0 for scoring purposes.

---

### Requirement 12: Human-Readable Report Generation

**User Story:** As a user, I want to see a clearly formatted terminal report after scanning a URL, so that I can read the analysis findings at a glance.

#### Acceptance Criteria

1. WHEN a scan completes, THE Report_Generator SHALL output a report to standard output formatted as plain text with labeled fields and section separators, containing: the analyzed URL, a list of all detected indicators, the Risk_Score as an integer out of 100, and the Classification.
2. IF the `--verbose` flag is provided, THEN THE Report_Generator SHALL include the individual result and the numeric risk contribution (e.g., `+25 pts`) of every check in the report, including checks that produced no flags.
3. WHEN no indicators are detected, THE Report_Generator SHALL output the URL, a Risk_Score of 0, and a Classification of "Safe".
4. THE Report_Generator SHALL prefix each detected indicator line with the Unicode character `✓` (U+2713) to visually distinguish flagged items from informational text.
5. IF a scan fails before producing any results — due to a validation error or unrecoverable exception — THEN THE Report_Generator SHALL output an error message to standard error and exit with a non-zero status code without writing a partial report to standard output.

---

### Requirement 13: JSON Output

**User Story:** As a developer, I want to retrieve analysis results in structured JSON format, so that I can integrate PhishDetect CLI into scripts and automated pipelines.

#### Acceptance Criteria

1. WHEN the `--json` flag is provided, THE Report_Generator SHALL output the analysis result as a valid JSON document to standard output instead of the human-readable report.
2. WHEN the `--json` flag is provided, THE Report_Generator SHALL include the following top-level fields in the JSON output: `url` (string), `risk_score` (integer), `classification` (string), and `checks` (object).
3. WHEN the `--json` flag is provided, THE Report_Generator SHALL include exactly the following keys in the `checks` object: `ip_based`, `blacklisted`, `redirects`, `url_length`, `suspicious_tld`, `obfuscation_detected`, `suspicious_chars`, `subdomain_abuse`, and `ssl_valid`.
4. WHEN the `--json` flag is provided, THE Report_Generator SHALL write no human-readable content to standard output; progress and status messages SHALL be written to standard error.
5. THE Report_Generator SHALL produce JSON output such that parsing the JSON and re-serializing it produces a document with the same keys and values as the original.
6. WHEN the `--json` flag is provided and a check cannot complete (e.g., network failure, API unavailability), THE Report_Generator SHALL represent that check in the `checks` object with a `"status": "inconclusive"` or `"status": "skipped"` field rather than omitting the key.

---

### Requirement 14: Batch URL Scanning

**User Story:** As a SOC engineer, I want to analyze multiple URLs from a file in a single command, so that I can process threat feeds efficiently without running the tool repeatedly.

#### Acceptance Criteria

1. WHEN the `scan` subcommand is invoked with a file path argument, THE Batch_Processor SHALL read the file, extract one URL per non-empty, non-blank line, and silently skip blank and whitespace-only lines.
2. THE Batch_Processor SHALL run the full analysis pipeline (all checks defined in Requirements 1–11) on each URL sequentially.
3. WHEN all URLs have been processed, THE Batch_Processor SHALL output a summary report containing: the total number of URLs scanned, the count of each Classification level, and the highest-risk URL found; where ties in Risk_Score are broken by the URL's position in the input file (earlier URL wins).
4. THE Batch_Processor SHALL output individual analysis results for each URL in addition to the summary.
5. THE Batch_Processor SHALL export the complete batch results to a JSON file named `phishdetect_batch_results.json` in the current working directory, overwriting any existing file with the same name.
6. IF the input file path does not exist or cannot be read, THEN THE Batch_Processor SHALL display an error message and exit with a non-zero status code.
7. IF a URL in the batch file fails validation (as defined by Requirement 1), THEN THE Batch_Processor SHALL record the validation error for that URL, skip it, and continue processing the remaining URLs.
8. THE Batch_Processor SHALL support input files containing up to 10,000 URLs.
9. IF the input file contains more than 10,000 URLs, THEN THE Batch_Processor SHALL display an error message stating the file exceeds the maximum supported URL count and exit with a non-zero status code.

---

### Requirement 15: Offline Mode

**User Story:** As a user, I want to run phishing analysis without network access, so that I can scan URLs in air-gapped or restricted environments.

#### Acceptance Criteria

1. WHEN the `--offline` flag is provided, THE PhishDetect_CLI SHALL perform all local analysis checks (URL validation, domain analysis, IP detection, length analysis, obfuscation detection, suspicious character detection, subdomain abuse detection) without making any outbound network requests, including DNS resolution, HTTP/HTTPS calls, or external API calls.
2. WHEN the `--offline` flag is provided, THE PhishDetect_CLI SHALL skip redirect analysis, blacklist verification, and SSL/TLS validation, and SHALL mark each skipped check as "skipped (offline mode)" in both the human-readable report and the JSON output.
3. WHEN the `--offline` flag is provided, THE Risk_Engine SHALL compute the Risk_Score as the arithmetic sum of contributions from completed local checks only, clamped to 0–100, using the same classification thresholds defined in Requirement 11.
4. WHEN the `--offline` flag is provided, THE Report_Generator SHALL represent each skipped network-dependent check in the JSON output `checks` object with `"status": "skipped"`.

---

### Requirement 16: Performance and Reliability

**User Story:** As a user, I want scans to complete quickly and the tool to handle network failures gracefully, so that I can rely on PhishDetect CLI in time-sensitive and automated workflows.

#### Acceptance Criteria

1. WHEN a single URL is scanned with all network checks enabled and all external APIs responding within their normal SLA, THE PhishDetect_CLI SHALL complete and output results within 3 seconds measured from argument parsing to final output.
2. THE PhishDetect_CLI SHALL be ready to accept and begin processing a command-line argument within 1 second of process start on all supported platforms, measured from process launch to first argument read.
3. IF any individual network check encounters a timeout (defined as no response within 10 seconds per hop or API call) or connection failure, THEN THE PhishDetect_CLI SHALL catch the exception, record the check as inconclusive with a message identifying which check timed out, continue analysis of remaining checks, and include the inconclusive result in the final report.
4. THE PhishDetect_CLI SHALL complete analysis for at least 99 out of every 100 URLs submitted in a batch of 100 URLs under normal operating conditions (all APIs reachable, no system resource exhaustion).
5. WHEN a per-check network timeout is triggered, THE PhishDetect_CLI SHALL record that the check reached the 10-second timeout threshold and display this information as part of the inconclusive result in both the human-readable report and the JSON output.

---

### Requirement 17: Security and API Key Handling

**User Story:** As a security-conscious user, I want the tool to handle credentials securely and avoid storing analyzed URLs, so that my investigations do not create unintended data exposure.

#### Acceptance Criteria

1. THE PhishDetect_CLI SHALL NOT persist analyzed URLs to disk, logs, or any external service at any point during the process lifetime, including during batch scans.
2. THE PhishDetect_CLI SHALL communicate with all external APIs exclusively over HTTPS.
3. THE PhishDetect_CLI SHALL read API keys from environment variables or a local configuration file; API keys SHALL NOT be accepted as positional or named command-line arguments.
4. IF a configuration file containing API keys has permissions that allow read access by users other than the file owner, THEN THE PhishDetect_CLI SHALL emit a warning to standard error indicating the file permissions are insecure before proceeding.
5. IF an API key is absent, malformed, or rejected by the API (HTTP 401 or 403 response), THEN THE PhishDetect_CLI SHALL skip the corresponding service, report it as unavailable in both the human-readable and JSON output, and continue analysis using the remaining checks.

---

### Requirement 18: Cross-Platform Portability

**User Story:** As a system administrator, I want PhishDetect CLI to run on Linux, Windows, and macOS without modification, so that I can deploy it across heterogeneous environments.

#### Acceptance Criteria

1. THE PhishDetect_CLI SHALL run from the same source distribution without platform-specific modification on Linux (x86-64), Windows 10 or later (x86-64), and macOS 12 or later (x86-64 and ARM64).
2. THE PhishDetect_CLI SHALL use only cross-platform Python standard library modules and third-party dependencies explicitly listed in the project's `requirements.txt` file.
3. THE PhishDetect_CLI SHALL produce identical analysis results for the same URL on all supported platforms for all deterministic local checks (URL validation, domain analysis, IP detection, length analysis, obfuscation detection, suspicious character detection, subdomain abuse detection); results from network-dependent checks (redirect analysis, blacklist verification, SSL/TLS validation) are excluded from this guarantee as they depend on network state.

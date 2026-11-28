# SQL-06: Boolean-based Blind SQL Injection - On

## Objective

Evaluate the observed blocking behavior of
ModSecurity v3 and OWASP CRS against automated
Boolean-based blind SQL Injection testing in
a controlled DVWA laboratory environment.

## Experiment Configuration

| Parameter | Value |
|---|---|
| Experiment ID | SQL-06 |
| Date | 2026-11-26 |
| Tool | sqlmap 1.10.4#stable |
| Application | DVWA |
| Module | SQL Injection (Blind) |
| Security level | Low |
| WAF mode | On |
| CRS version | 4.30.0 |
| Blocking PL | 1 |
| Detection PL | 1 |
| Inbound threshold | 5 |
| Outbound threshold | 4 |

## Verified Results

| Metric | Observed value |
|---|---:|
| NGINX HTTP requests | 21 |
| ModSecurity transactions | 21 |
| Matching request positions | 21 |
| HTTP 403 responses | 21 |
| Verified blocking decisions | 21 |
| Distinct CRS rule IDs | 16 |
| CRS rule occurrences | 74 |
| Unique request-rule pairs | 71 |
| Minimum inbound score | 5 |
| Maximum inbound score | 90 |
| Mean inbound score | 12.86 |
| Median inbound score | 10 |

All observed requests were blocked by rule
949110 during phase 2.

## Inbound Anomaly Score Distribution

| Score | Requests |
|---:|---:|
| 5 | 8 |
| 10 | 10 |
| 20 | 2 |
| 90 | 1 |

## Repository Contents

- configuration/: Recorded and verified settings.
- tool-output/: Original sqlmap output.
- logs/: Sanitized audit log and NGINX logs.
- analysis/: Parser, transaction CSV and summary.
- evidence/: Representative transactions and source checksums.
- SQL-06-metadata.txt: Original experiment metadata.
- checksums.sha256: File integrity manifest.

## Representative Evidence

| Transaction | Score | HTTP status |
|---|---:|---:|
| 01 | 5 | 403 |
| 02 | 90 | 403 |
| 07 | 10 | 403 |
| 12 | 20 | 403 |

## Reproduce the Log Analysis

Run from the experiment directory:

    python3 analysis/parse_transactions.py \
        logs/SQL-06-nginx-access-full.log \
        logs/SQL-06-modsec-audit-sanitized.log \
        /tmp/SQL-06-reproduced.csv

Use a new output path if the file already exists.

Compare the reproduced CSV:

    cmp analysis/SQL-06-transactions.csv \
        /tmp/SQL-06-reproduced.csv

Verify repository file integrity:

    sha256sum -c checksums.sha256

## Data Sanitization

Cookie headers were redacted from 21 audit
transactions. Original logs remain in the
private research archive.

Transaction analysis before and after
sanitization produced byte-identical CSV files.

Final public-release privacy review is pending.

## Interpretation and Limitations

Rule 913100 matched all 21 requests.
Rule 942100 matched 13 requests.

The observed results demonstrate blocking
behavior under the tested configuration.

They do not demonstrate removal of the
underlying application vulnerability.

The exact execution command and historical
configuration snapshot were not independently
verified.

Backend application logs, outbound anomaly
scores and request processing latency were
not independently evaluated.

This experiment is part of the automated tool
evaluation, not the controlled quantitative
performance evaluation dataset.

See analysis/SQL-06-verified-summary.txt for
the detailed results and limitations.

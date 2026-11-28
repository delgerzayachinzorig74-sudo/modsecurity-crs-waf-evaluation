# SQL-05 — UNION-based SQL Injection (On)

## Objective

Verify actual WAF blocking during automated
UNION-based SQL Injection vulnerability testing
in a controlled DVWA laboratory environment.

## Configuration

| Parameter | Value |
|---|---|
| Tool | sqlmap 1.10.4#stable |
| Application | DVWA |
| Security level | Low |
| WAF mode | On |
| OWASP CRS | 4.30.0 |
| Blocking PL | 1 |
| Detection PL | 1 |
| Inbound threshold | 5 |
| Outbound threshold | 4 |

## Verified results

| Metric | Result |
|---|---:|
| NGINX HTTP requests | 26 |
| ModSecurity transactions | 26 |
| Matching request positions | 26 |
| HTTP 403 responses | 26 |
| Blocked transactions | 26 |
| Matching audit/error blocking records | 26 |
| Distinct CRS rule IDs | 15 |
| CRS rule occurrences | 88 |
| Unique request-rule pairs | 85 |
| Requests matching rule 913100 | 26 |
| Requests matching rule 942100 | 21 |
| Requests blocked by rule 949110 | 26 |
| Minimum inbound score | 5 |
| Maximum inbound score | 90 |
| Mean inbound score | 12.12 |
| Median inbound score | 10 |

All recorded blocking decisions occurred during
phase 2.

## Anomaly score distribution

| Inbound score | Requests |
|---:|---:|
| 5 | 5 |
| 10 | 20 |
| 90 | 1 |
| Total | 26 |

## Directory contents

- SQL-05-metadata.txt: Original experiment metadata.
- configuration/: Verified configuration settings.
- tool-output/: Original sqlmap console output.
- logs/: Sanitized audit log and unchanged NGINX logs.
- analysis/: Parser, transaction CSV and verified summary.
- evidence/: Selected sanitized transactions and source checksums.
- checksums.sha256: Directory integrity manifest.

## Reproduce transaction analysis

Run the following command from this directory:

    python3 analysis/parse_transactions.py \
    logs/SQL-05-nginx-access-full.log \
    logs/SQL-05-modsec-audit-sanitized.log \
    analysis/SQL-05-transactions-reproduced.csv

Compare the reproduced CSV with the verified CSV:

    cmp analysis/SQL-05-transactions.csv \
    analysis/SQL-05-transactions-reproduced.csv

The parser requires a new output filename.

## Integrity and privacy

Original source files are retained in a separate
private archive.

Cookie header values were redacted from the audit
log and selected transaction evidence.

The transaction analysis was reproduced after
sanitization, and the resulting CSV was byte-identical
to the original analysis CSV.

The source checksum manifest refers to the archived
original files, not their sanitized copies.

Final public-release privacy review is pending.

## Interpretation

Sqlmap did not identify an injectable parameter
under the recorded WAF blocking configuration.

Rule 913100 matched all requests, while rule 942100
matched 21 requests. Therefore, the blocking results
cannot be attributed exclusively to SQL Injection
detection.

This experiment demonstrates automated scanner
blocking behavior. It is not used directly to
calculate Attack blocking efficiency (%),
Request processing latency overhead (ms), or
False positive identification rate.

See the verified summary for detailed evidence
and experimental limitations.

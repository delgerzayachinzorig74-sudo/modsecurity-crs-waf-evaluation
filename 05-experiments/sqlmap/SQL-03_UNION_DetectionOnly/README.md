# SQL-03 - UNION-based SQL Injection (DetectionOnly)

## Objective

Evaluate ModSecurity and OWASP CRS rule matching
and anomaly scoring during automated SQL Injection
vulnerability identification without blocking requests.

## Experiment configuration

| Parameter | Value |
|---|---|
| Experiment date | 2026-11-26 |
| Application | DVWA |
| Security level | Low |
| Tool | sqlmap 1.10.4#stable |
| Technique | UNION-based SQL Injection |
| WAF condition | DetectionOnly |
| CRS version | 4.30.0 |
| Blocking PL | 1 |
| Detection PL | 1 |
| Inbound threshold | 5 |
| Outbound threshold | 4 |

## Verified results

| Metric | Result |
|---|---:|
| Requests reported by sqlmap | 25 |
| NGINX requests | 35 |
| ModSecurity transactions | 35 |
| Matching request positions | 35 |
| HTTP 200 responses | 35 |
| Distinct CRS rule IDs | 18 |
| CRS rule ID occurrences | 183 |
| Unique transaction-rule pairs | 180 |
| Transactions matching rule 913100 | 35 |
| Transactions matching rule 942100 | 32 |
| Transactions matching rule 949110 | 35 |
| Minimum inbound anomaly score | 5 |
| Maximum inbound anomaly score | 90 |
| Mean inbound anomaly score | 21.29 |
| Median inbound anomaly score | 25 |

## Directory structure

- configuration/: Recorded experiment settings.
- tool-output/: Original sqlmap output.
- logs/: Access log and cookie-redacted audit log.
- analysis/: Processing script, CSV and verified summary.
- evidence/: Source checksums and transaction evidence.

## Reproducibility

Run from the experiment directory:

    python3 analysis/parse_transactions.py \
        logs/SQL-03-nginx-access-full.log \
        logs/SQL-03-modsec-audit-sanitized.log \
        analysis/reproduced-transactions.csv

Compare the reproduced dataset:

    cmp analysis/SQL-03-transactions.csv \
        analysis/reproduced-transactions.csv

## Data integrity and privacy

Original logs are retained in a separate private archive.

Cookie header values were redacted from the audit log
and transaction evidence.

The CSV generated from the redacted audit log was
identical to the CSV generated from the archived log.

Source checksums refer to archived source files.
The final checksum manifest refers to repository files.

A complete public-release privacy review is pending.

## Limitations

Not all scanner requests are attack requests.

Scanner detection rule 913100 affects anomaly scores.

The difference between the sqlmap reported request count
and the server-side request count remains unexplained.

The original historical configuration snapshot and
exact execution command have not been verified.

This experiment demonstrates rule matching and anomaly
scoring in DetectionOnly mode. It does not independently
measure the three controlled WAF evaluation metrics.

# SQL-04: Boolean-based Blind SQL Injection — DetectionOnly

## Objective

Evaluate OWASP CRS rule matches and inbound anomaly
scores during automated Boolean-based Blind SQL
Injection vulnerability identification using sqlmap,
without enforcing WAF blocking.

## Experimental conditions

| Parameter | Value |
|---|---|
| Application | DVWA |
| Security level | Low |
| Tool | sqlmap 1.10.4#stable |
| WAF engine | ModSecurity v3 |
| CRS version | 4.30.0 |
| Engine mode | DetectionOnly |
| Blocking paranoia level | 1 |
| Detection paranoia level | 1 |
| Inbound threshold | 5 |
| Outbound threshold | 4 |

## Verified results

| Indicator | Result |
|---|---:|
| Requests reported by sqlmap | 40 |
| NGINX HTTP requests | 52 |
| ModSecurity transactions | 52 |
| Matching request positions | 52 |
| Matching HTTP statuses | 52 |
| HTTP 200 responses | 46 |
| HTTP 404 responses | 6 |
| HTTP 403 responses | 0 |
| Requests matching rule 913100 | 52 |
| Requests matching rule 942100 | 46 |
| Requests matching rule 949110 | 52 |
| Distinct CRS rule IDs | 18 |
| CRS rule occurrences | 182 |
| Unique request-rule pairs | 179 |
| Minimum inbound anomaly score | 5 |
| Maximum inbound anomaly score | 90 |
| Mean inbound anomaly score | 12.60 |
| Median inbound anomaly score | 10 |
| Requests reaching the threshold | 52 |

## Inbound anomaly score distribution

| Score | Requests |
|---:|---:|
| 5 | 6 |
| 10 | 33 |
| 15 | 8 |
| 20 | 3 |
| 25 | 1 |
| 90 | 1 |

## Selected evidence

| Transaction | Condition | Score | HTTP status |
|---|---|---:|---:|
| 01 | Baseline | 5 | 200 |
| 04 | Numeric identifier | 5 | 404 |
| 39 | True Boolean condition | 10 | 200 |
| 40 | False Boolean condition | 10 | 404 |
| 41 | False Boolean condition | 10 | 404 |
| 42 | True Boolean condition | 10 | 200 |

Transactions 39-42 matched the same CRS rules
but produced different HTTP responses.

## Directory structure

- `configuration/`: Documented experiment settings.
- `tool-output/`: Original sqlmap console output.
- `logs/`: Verified access and sanitized audit logs.
- `analysis/`: Transaction parser, CSV and summary.
- `evidence/`: Selected transactions and source checksums.
- `SQL-04-metadata.txt`: Original experiment metadata.
- `checksums.sha256`: Final file integrity manifest.

## Reproduce the analysis

Run from this experiment directory:

    python3 analysis/parse_transactions.py \
      logs/SQL-04-nginx-access-full.log \
      logs/SQL-04-modsec-audit-sanitized.log \
      analysis/SQL-04-reproduced.csv

The output file must not already exist.

Compare the reproduced CSV with the verified dataset:

    cmp analysis/SQL-04-transactions.csv \
        analysis/SQL-04-reproduced.csv

## Integrity verification

    sha256sum -c checksums.sha256

## Data handling

Cookie header values were redacted from the audit log.
The original logs are retained separately in a private
archive.

The transaction CSV was reproduced after sanitization
and verified to be identical to the original analysis.

A comprehensive public-release privacy review is pending.

## Interpretation and limitations

The anomaly score threshold was reached by all 52
requests, but DetectionOnly mode did not enforce
blocking.

HTTP 404 responses are not counted as WAF blocks.

Scanner identification rule matches must be
distinguished from SQL Injection detection.

The difference between the sqlmap-reported request
count and the server-observed count was not resolved.

This experiment is separate from the controlled
quantitative WAF performance evaluation.

See analysis/SQL-04-verified-summary.txt for the
complete verified results and limitations.

# SQLmap Experiment Results

## Objective

Evaluate ModSecurity v3 and OWASP CRS behavior
during automated SQL Injection vulnerability testing
in a controlled DVWA laboratory environment.

## Experiment Conditions

- ModSecurity: 3.0.17
- OWASP CRS: 4.30.0
- SQLmap: 1.10.4#stable
- Blocking paranoia level: 1
- Detection paranoia level: 1
- Inbound anomaly threshold: 5
- Outbound anomaly threshold: 4

## Experiment Matrix

| ID | Technique | WAF condition |
|---|---|---|
| SQL-01 | UNION-based | Direct |
| SQL-02 | Boolean-based blind | Direct |
| SQL-03 | UNION-based | DetectionOnly |
| SQL-04 | Boolean-based blind | DetectionOnly |
| SQL-05 | UNION-based | On |
| SQL-06 | Boolean-based blind | On |

## Verified Results

- Total experiments: 6
- Verified WAF transactions: 134
- DetectionOnly transactions: 87
- On transactions: 47
- HTTP 200 responses: 81
- HTTP 404 responses: 6
- HTTP 403 responses: 47
- Verified blocking decisions: 47
- Unique CRS rule IDs: 19
- CRS rule occurrences: 527
- Unique request-rule pairs: 515
- Custom rule occurrences: 134
- Minimum inbound anomaly score: 5
- Maximum inbound anomaly score: 90
- Mean inbound anomaly score: 14.81
- Median inbound anomaly score: 10
- Requests reaching inbound threshold: 134

## Key Findings

SQLmap identified both SQL Injection techniques
under Direct and DetectionOnly conditions.

Under On conditions, SQLmap did not identify
the tested parameters as injectable.

All 47 requests in the On experiments were blocked
by rule 949110 during phase 2.

Rule 913100 matched all 134 WAF transactions.
Rule 942100 matched 112 transactions.

These findings demonstrate WAF rule evaluation,
anomaly scoring, and blocking behavior under
the recorded experiment conditions.

## Directory Structure

    data/          Consolidated transaction dataset
    scripts/       Analysis and chart generation
    tables/        Statistical CSV tables
    charts/        PNG and PDF visualizations
    verification/  Integrity verification records

## Limitations

- Direct request counts were not independently
  verified using server-side logs.
- SQLmap requests were adaptive and differed
  between experiment conditions.
- Not all requests represented malicious inputs.
- Scanner detection influenced anomaly scores
  and blocking decisions.
- Blocking does not demonstrate removal of the
  underlying application vulnerability.
- Outbound anomaly scores were not recorded
  in the consolidated dataset.
- Historical configuration snapshots and exact
  execution commands were not fully available.
- These results are not the controlled dataset
  used to calculate the three primary WAF metrics.
- Final public-release privacy review is pending.
- Detailed visual review of all charts is pending.

## Integrity

Individual experiment files are protected by
SHA-256 manifests.

The consolidated results have a separate
SHA-256 checksum manifest.

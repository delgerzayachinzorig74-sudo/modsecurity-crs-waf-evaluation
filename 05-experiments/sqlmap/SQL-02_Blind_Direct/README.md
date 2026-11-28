# SQL-02 — Boolean-based Blind SQL Injection (Direct)

## 1. Objective

Identify the Boolean-based Blind SQL Injection
vulnerability in DVWA without WAF protection.

## 2. Experiment conditions

- Experiment ID: SQL-02
- Date: 2026-11-26
- Start time: 14:56:59
- End time: 14:57:01
- Tool: sqlmap 1.10.4#stable
- Target IP: 192.168.1.10
- WAF condition: Direct (experiment context)
- HTTP method: GET
- Parameter: id

## 3. Results

- Vulnerability identified: Yes
- Injection type: Boolean-based Blind
- Response comparison string: exists
- Reported identification requests: 40
- Reported HTTP 404 responses: 6
- DBMS: MySQL (MariaDB fork)
- Web server: Apache 2.4.69
- PHP version: 8.5.12
- Server OS: Linux Debian

## 4. Evidence

- tool-output/SQL-02-blind-output.txt
- SQL-02-metadata-reconstructed.txt
- analysis/SQL-02-verified-summary.txt
- evidence/SQL-02-source-checksum.sha256

## 5. Verification

The archived tool output was copied and compared
with the source file.

The source checksum was established on 2026-11-28.
It is not an experiment-time checksum.

## 6. Limitations

- Original metadata is unavailable.
- Metadata was reconstructed after the experiment.
- The exact execution command is not verified.
- The complete target URL is not verified.
- DVWA security level is not independently verified.
- Total HTTP traffic is not independently verified.
- Per-request HTTP status codes are not verified.
- The cause of the six HTTP 404 responses is unknown.
- Request processing latency was not measured.
- WAF anomaly scoring is not applicable.
- WAF blocking efficiency is not applicable.

Shared sqlmap output files are retained in the
private archive and excluded from this directory.

## 7. Experiment classification

Automated vulnerability identification experiment.

This experiment is not included in the controlled
quantitative WAF performance dataset.

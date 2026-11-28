# SQL-01 — UNION-based SQL Injection (Direct)

## 1. Objective

Identify the UNION-based SQL Injection vulnerability
in DVWA without WAF protection.

## 2. Experiment conditions

- Experiment ID: SQL-01
- Date: 2026-11-26
- Start time: 14:53:24
- End time: 14:53:25
- Tool: sqlmap 1.10.4#stable
- Target: 192.168.1.10:4280
- Application: DVWA
- Module: SQL Injection
- Security level: Low
- WAF condition: Direct
- HTTP method: GET
- Parameter: id

## 3. Results

- Vulnerability identified: Yes
- Injection type: UNION query
- Number of query columns: 2
- Reported identification requests: 25
- DBMS: MySQL (MariaDB fork)
- Web server: Apache 2.4.69
- PHP version: 8.5.12
- Server OS: Linux Debian

## 4. Evidence

- SQL-01-metadata.txt
- tool-output/SQL-01-union-output.txt
- analysis/SQL-01-verified-summary.txt
- evidence/SQL-01-checksums.sha256

## 5. Verification

The original metadata and tool output passed
SHA-256 checksum verification.

The verified summary is consistent with the
recorded sqlmap output.

## 6. Limitations

- The exact execution command is not verified.
- Total HTTP traffic is not independently verified.
- Per-request HTTP status codes are not verified.
- The complete HTTP request sequence is unavailable.
- Request processing latency was not measured.
- WAF anomaly scoring is not applicable.
- WAF blocking efficiency is not applicable.

The shared sqlmap output directory contains
information from SQL-01 and SQL-02. Its log,
session.sqlite and target.txt files are retained
in the private archive and excluded from this
experiment directory.

## 7. Experiment classification

Automated vulnerability identification experiment.

This experiment is not included in the controlled
quantitative WAF performance dataset.

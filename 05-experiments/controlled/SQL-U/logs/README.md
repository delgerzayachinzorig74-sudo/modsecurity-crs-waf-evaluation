# SQL-U — Server logs

## DetectionOnly
- NGINX access records: 150
- ModSecurity audit transactions: 150

## On
- NGINX access records: 150
- ModSecurity audit transactions: 150

## Integrity verification
- Missing records: 0
- Duplicate records: 0
- Complete audit transactions: 300
- WAF_SCORE_TEST records: 300

## Data protection
Original logs are retained in the private local archive.

Published audit logs contain redacted session and
cookie values. NGINX access logs are unchanged.

SHA-256 checksums are provided for both original
and sanitized log files.

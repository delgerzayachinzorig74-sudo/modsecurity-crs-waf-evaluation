# SQL-U — Controlled experiment plan

## Experimental parameters

- Module: DVWA SQL Injection
- Technique: UNION-based SQL Injection
- Security level: Low
- Attack cases: 10
- Benign cases: 5
- Repetitions per case: 10
- Concurrent workers: 5
- Execution: ThreadPoolExecutor
- Blocking paranoia level: 1
- Detection paranoia level: 1
- Inbound anomaly threshold: 5
- Outbound anomaly threshold: 4

## Experimental conditions

| Condition | Attack | Benign | Total |
|-----------|-------:|-------:|------:|
| Direct | 100 | 50 | 150 |
| DetectionOnly | 100 | 50 | 150 |
| On | 100 | 50 | 150 |
| Total | 300 | 150 | 450 |

## Evaluation metrics

1. Attack blocking efficiency (%)
2. Request processing latency overhead (ms)
3. False positive identification rate

## Data integrity

- Use the frozen dataset.
- Verify dataset SHA-256 checksums.
- Keep pilot results separate.
- Preserve individual repetition identifiers.
- Correlate client and server records.
- Exclude credentials and session cookies from GitHub.

## Status

Planned. Main experiment not yet executed.

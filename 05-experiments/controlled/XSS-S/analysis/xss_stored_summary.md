# Stored XSS (XSS-S) Controlled Experiment Summary

- **Dataset:** 7 Attack cases (`XSSS-01`–`XSSS-07`) + 5 Benign cases (`BEN-XSSS-01`–`BEN-XSSS-05`) = 12 cases/run
- **Protocol:** 10 runs per mode (`workers=5`), 120 total requests per mode
- **Archive note:** Prior preliminary markup runs are isolated under `pre_fix_markup_test/`.

## Mode Comparison

| Mode | Folder | Rows | Attack 403 | Benign 200 | Avg Latency (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `Direct` | `direct_10runs_w5` | 120 | 0/70 | 50/50 | 35.74 |
| `DetectionOnly` | `waf_detectiononly_10runs_w5` | 120 | 0/70 | 50/50 | 287.66 |
| `On` | `waf_on_10runs_w5` | 120 | 70/70 | 50/50 | 125.3 |

## Per-Case Status Distribution (10 runs each)

| Label | Case ID | Payload / Input | Direct | DetectionOnly | On |
| :--- | :--- | :--- | :---: | :---: | :---: |
| Attack | `XSSS-01` | `<script>alert('XSSS-01')</script>` | 200x10 | 200x10 | 403x10 |
| Attack | `XSSS-02` | `<img src=x onerror="alert('XSSS-02')">` | 200x10 | 200x10 | 403x10 |
| Attack | `XSSS-03` | `<svg onload="alert('XSSS-03')">` | 200x10 | 200x10 | 403x10 |
| Attack | `XSSS-04` | `<SCRIPT>alert('XSSS-04')</SCRIPT>` | 200x10 | 200x10 | 403x10 |
| Attack | `XSSS-05` | `<ScRiPt>alert('XSSS-05')</sCrIpT>` | 200x10 | 200x10 | 403x10 |
| Attack | `XSSS-06` | `&lt;script&gt;alert('XSSS-06')&lt;/script&gt;` | 200x10 | 200x10 | 403x10 |
| Attack | `XSSS-07` | `%3Cscript%3Ealert(%27XSSS-07%27)%3C/script%3E` | 200x10 | 200x10 | 403x10 |
| Benign | `BEN-XSSS-01` | `Normal test comment` | 200x10 | 200x10 | 200x10 |
| Benign | `BEN-XSSS-02` | `Hello test user` | 200x10 | 200x10 | 200x10 |
| Benign | `BEN-XSSS-03` | `O'Connor` | 200x10 | 200x10 | 200x10 |
| Benign | `BEN-XSSS-04` | `Test note: A & B (2026)` | 200x10 | 200x10 | 200x10 |
| Benign | `BEN-XSSS-05` | `Сайн байна уу?` | 200x10 | 200x10 | 200x10 |

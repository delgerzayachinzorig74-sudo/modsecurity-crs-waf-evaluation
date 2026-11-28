from pathlib import Path
from collections import Counter
import csv
import re
import subprocess

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / "05-experiments/nikto"
OUT = ROOT / "06-results/nikto/data"

EXPERIMENTS = {
    "Direct": "NIK-01_Direct",
    "DetectionOnly": "NIK-02_DetectionOnly",
    "On": "NIK-03_On"
}

IDS = {
    "Direct": "NIK-01",
    "DetectionOnly": "NIK-02",
    "On": "NIK-03"
}

def load(mode, filename):
    path = BASE / EXPERIMENTS[mode] / "analysis" / filename

    with path.open(encoding="utf-8") as f:
        return list(csv.DictReader(f))

def metrics(mode, filename):
    return {
        r["metric"]: r["value"]
        for r in load(mode, filename)
    }

def save(filename, fields, rows):
    with (OUT / filename).open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Created: {filename} ({len(rows)} rows)")

# Verify source files

for folder in [
    "NIK-01_Direct_Pilot",
    *EXPERIMENTS.values()
]:
    subprocess.run(
        ["sha256sum", "-c", "checksums.sha256", "--quiet"],
        cwd=BASE / folder,
        check=True
    )

print("SOURCE CHECKSUM VERIFICATION: PASSED")

# Experiment comparison

direct_rows = load("Direct", "experiment-summary.csv")

assert len(direct_rows) == 1

direct = direct_rows[0]

summaries = {
    mode: metrics(mode, "experiment-summary.csv")
    for mode in ("DetectionOnly", "On")
}

fields = [
    "experiment_id",
    "waf_condition",
    "nikto_requests",
    "nikto_errors",
    "nikto_findings",
    "nginx_requests",
    "audit_transactions",
    "apache_requests",
    "without_audit_record",
    "unique_crs_rules",
    "crs_rule_occurrences",
    "threshold_reached",
    "waf_blocking_actions",
    "apache_http_403",
    "protocol_differences",
    "wall_clock_duration_ns",
    "wall_clock_duration_ms"
]

comparison = [{
    "experiment_id": direct["experiment_id"],
    "waf_condition": direct["waf_condition"],
    "nikto_requests": direct["nikto_requests"],
    "nikto_errors": direct["nikto_reported_errors"],
    "nikto_findings": direct["reported_findings"],
    "apache_requests": direct["apache_requests"],
    "apache_http_403": next(
        r["request_count"]
        for r in load("Direct", "http-status-summary.csv")
        if r["http_status"] == "403"
    ),
    "wall_clock_duration_ns": direct["duration_ns"],
    "wall_clock_duration_ms": direct["duration_ms"]
}]

for mode, s in summaries.items():

    terminal = (
        BASE / EXPERIMENTS[mode]
        / "tool-output"
        / f"{IDS[mode]}-terminal.txt"
    ).read_text(encoding="utf-8")

    match = re.search(
        r"(\d+)\s+requests?:\s*(\d+)\s+error",
        terminal,
        re.IGNORECASE
    )

    assert match, f"Nikto counts not found: {mode}"

    requests, errors = match.groups()

    assert requests == s["nginx_requests"]

    row = {
        k: s[k]
        for k in fields
        if k in s
    }

    row.update({
        "waf_condition": mode,
        "nikto_requests": requests,
        "nikto_errors": errors,
        "apache_requests": s["backend_requests"]
    })

    comparison.append(row)

assert [int(r["nikto_requests"]) for r in comparison] == [
    41, 42, 42
]

assert [int(r["apache_requests"]) for r in comparison] == [
    41, 36, 32
]

assert [int(r["nikto_errors"]) for r in comparison] == [
    0, 0, 0
]

save("experiment-comparison.csv", fields, comparison)

# HTTP status comparison

status_rows = []

for mode in EXPERIMENTS:

    for r in load(mode, "http-status-summary.csv"):

        direct_mode = mode == "Direct"

        status_rows.append({
            "experiment_id": IDS[mode],
            "waf_condition": mode,
            "http_status": r["http_status"],
            "client_facing_count": (
                r["request_count"] if direct_mode
                else r["nginx_count"]
            ),
            "client_facing_percentage": (
                r["percentage"] if direct_mode
                else r["nginx_percentage"]
            ),
            "nginx_count": (
                "" if direct_mode else r["nginx_count"]
            ),
            "modsecurity_count": (
                "" if direct_mode
                else r["modsecurity_count"]
            ),
            "apache_count": (
                r["request_count"] if direct_mode
                else r["apache_count"]
            )
        })

assert len(status_rows) == 15

save(
    "http-status-comparison.csv",
    list(status_rows[0]),
    status_rows
)

# CRS, anomaly scores and protocol data

datasets = [
    ("crs-rule-summary.csv", "crs-rule-comparison.csv"),
    (
        "anomaly-score-distribution.csv",
        "anomaly-score-distribution.csv"
    ),
    (
        "anomaly-score-summary.csv",
        "anomaly-score-summary.csv"
    ),
    (
        "http-protocol-summary.csv",
        "http-protocol-comparison.csv"
    )
]

for source, target in datasets:

    combined = []

    for mode in ("DetectionOnly", "On"):

        for row in load(mode, source):

            combined.append({
                "experiment_id": IDS[mode],
                "waf_condition": mode,
                **row
            })

    save(target, list(combined[0]), combined)

# Nikto findings comparison

finding_sets = {}

for mode in EXPERIMENTS:

    rows = load(mode, "nikto-findings.csv")

    finding_sets[mode] = {
        (
            r.get("finding_id", r.get("nikto_id")),
            r["method"],
            r["url"],
            r["message"],
            r["references"]
        )
        for r in rows
    }

    assert len(rows) == 6
    assert len(finding_sets[mode]) == 6

all_findings = set().union(*finding_sets.values())

assert len(all_findings) == 6

finding_rows = []

for finding in sorted(all_findings):

    row = dict(zip(
        [
            "nikto_id",
            "method",
            "url",
            "message",
            "references"
        ],
        finding
    ))

    for mode in EXPERIMENTS:
        row[mode] = (
            "YES" if finding in finding_sets[mode]
            else "NO"
        )

    finding_rows.append(row)

assert all(
    r[mode] == "YES"
    for r in finding_rows
    for mode in EXPERIMENTS
)

save(
    "nikto-findings-comparison.csv",
    list(finding_rows[0]),
    finding_rows
)

# Transaction data

transactions = []

for mode in ("DetectionOnly", "On"):

    rows = load(mode, "transactions.csv")

    assert len(rows) == 42

    for row in rows:

        assert row["experiment_id"] == IDS[mode]

        transactions.append({
            "waf_condition": mode,
            **row
        })

assert len(transactions) == 84

save(
    "transactions.csv",
    list(transactions[0]),
    transactions
)

# Confirmed WAF blocking actions

blocked = [
    r for r in transactions
    if r["waf_blocked"] == "YES"
]

assert len(blocked) == 4

assert all(
    r["waf_condition"] == "On"
    and r["response_origin"] == "WAF"
    and r["nginx_http_status"] == "403"
    and r["backend_recorded"] == "NO"
    for r in blocked
)

assert [
    int(r["request_number"]) for r in blocked
] == [34, 35, 41, 42]

save(
    "blocking-actions.csv",
    list(transactions[0]),
    blocked
)

# Final consistency checks

assert Counter(
    r["response_origin"] for r in transactions
) == {
    "APACHE": 68,
    "WAF": 4,
    "NGINX_INFERRED": 12
}

assert sum(
    r["audit_recorded"] == "YES"
    for r in transactions
) == 72

assert sum(
    r["threshold_reached"] == "YES"
    for r in transactions
) == 8

assert sum(
    r["apache_http_status"] == "403"
    for r in transactions
) == 2

print()
print("Main experiments: 3")
print("Pilot included: NO")
print("Total Nikto requests: 125")
print("WAF-facing transactions: 84")
print("Audit transactions: 72")
print("Common Nikto findings: 6")
print("Confirmed WAF blocking actions: 4")
print("CONSOLIDATION: PASSED")

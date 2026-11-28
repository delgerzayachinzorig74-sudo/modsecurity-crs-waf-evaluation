#!/usr/bin/env python3

import csv
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[3]
RESULTS = ROOT / "06-results/sqlmap"

DATA = RESULTS / "data/sqlmap-transactions.csv"

SUMMARY = (
    RESULTS / "tables"
    / "sqlmap-experiment-summary.csv"
)

OUTPUT_EXPERIMENT = (
    RESULTS / "tables"
    / "sqlmap-http-status-summary.csv"
)

OUTPUT_MODE = (
    RESULTS / "tables"
    / "sqlmap-http-status-by-mode.csv"
)

COLUMNS = [
    "total_requests",
    "http_200",
    "http_403",
    "http_404",
    "other_http_status",
    "http_200_pct",
    "http_403_pct",
    "http_404_pct",
    "other_http_status_pct",
    "verified_blocking_decisions"
]


def read_csv(path):

    with path.open(
        newline="", encoding="utf-8"
    ) as f:
        return list(csv.DictReader(f))


def summarize(rows):

    total = len(rows)

    assert total > 0

    assert all(
        r["nginx_http_status"]
        == r["modsecurity_http_status"]
        for r in rows
    )

    statuses = Counter(
        r["nginx_http_status"]
        for r in rows
    )

    blocked = sum(
        r["blocked"].lower() == "true"
        for r in rows
    )

    other = total - sum(
        statuses[s] for s in ("200", "403", "404")
    )

    return {
        "total_requests": total,
        "http_200": statuses["200"],
        "http_403": statuses["403"],
        "http_404": statuses["404"],
        "other_http_status": other,
        "http_200_pct":
            f'{statuses["200"] / total * 100:.2f}',
        "http_403_pct":
            f'{statuses["403"] / total * 100:.2f}',
        "http_404_pct":
            f'{statuses["404"] / total * 100:.2f}',
        "other_http_status_pct":
            f"{other / total * 100:.2f}",
        "verified_blocking_decisions": blocked
    }


def write_csv(path, columns, rows):

    with path.open(
        "x", newline="", encoding="utf-8"
    ) as f:

        writer = csv.DictWriter(
            f, fieldnames=columns
        )

        writer.writeheader()
        writer.writerows(rows)


transactions = read_csv(DATA)
experiment_summary = read_csv(SUMMARY)

assert len(transactions) == 134
assert len(experiment_summary) == 6

reference = {
    r["experiment_id"]: r
    for r in experiment_summary
}

experiment_results = []

for experiment in (
    "SQL-03",
    "SQL-04",
    "SQL-05",
    "SQL-06"
):

    selected = [
        r for r in transactions
        if r["experiment_id"] == experiment
    ]

    result = summarize(selected)

    ref = reference[experiment]

    assert result["total_requests"] == int(
        ref["nginx_requests"]
    )

    assert result["total_requests"] == int(
        ref["modsecurity_transactions"]
    )

    for status in ("200", "403", "404"):

        assert result[f"http_{status}"] == int(
            ref[f"verified_http_{status}"]
        )

    assert result["verified_blocking_decisions"] == int(
        ref["verified_blocking_decisions"]
    )

    assert result["other_http_status"] == 0

    experiment_results.append({
        "experiment_id": experiment,
        "attack_type": ref["attack_type"],
        "waf_mode": ref["waf_mode"],
        **result
    })


mode_results = []

for mode in ("DetectionOnly", "On"):

    selected = [
        r for r in transactions
        if r["waf_mode"] == mode
    ]

    mode_results.append({
        "waf_mode": mode,
        **summarize(selected)
    })


total_result = summarize(transactions)

assert total_result["total_requests"] == 134
assert total_result["http_200"] == 81
assert total_result["http_403"] == 47
assert total_result["http_404"] == 6
assert total_result["other_http_status"] == 0
assert total_result["verified_blocking_decisions"] == 47

assert mode_results[0]["total_requests"] == 87
assert mode_results[0]["http_200"] == 81
assert mode_results[0]["http_404"] == 6
assert mode_results[0]["http_403"] == 0
assert mode_results[0]["verified_blocking_decisions"] == 0

assert mode_results[1]["total_requests"] == 47
assert mode_results[1]["http_403"] == 47
assert mode_results[1]["verified_blocking_decisions"] == 47

mode_results.append({
    "waf_mode": "All WAF experiments",
    **total_result
})

assert not OUTPUT_EXPERIMENT.exists()
assert not OUTPUT_MODE.exists()

write_csv(
    OUTPUT_EXPERIMENT,
    ["experiment_id", "attack_type", "waf_mode"]
    + COLUMNS,
    experiment_results
)

write_csv(
    OUTPUT_MODE,
    ["waf_mode"] + COLUMNS,
    mode_results
)

print("SQLMAP: HTTP Status Analysis")
print("=" * 60)

for row in experiment_results:

    print()
    print("Experiment:", row["experiment_id"])
    print("WAF mode:", row["waf_mode"])
    print("Total requests:", row["total_requests"])
    print("HTTP 200:", row["http_200"])
    print("HTTP 403:", row["http_403"])
    print("HTTP 404:", row["http_404"])
    print("Verified blocking decisions:",
          row["verified_blocking_decisions"])

print()
print("=" * 60)
print("SUMMARY BY WAF MODE")
print("=" * 60)

for row in mode_results:

    print()
    print("WAF mode:", row["waf_mode"])
    print("Total requests:", row["total_requests"])
    print("HTTP 200:", row["http_200"],
          f'({row["http_200_pct"]}%)')
    print("HTTP 403:", row["http_403"],
          f'({row["http_403_pct"]}%)')
    print("HTTP 404:", row["http_404"],
          f'({row["http_404_pct"]}%)')
    print("Verified blocking decisions:",
          row["verified_blocking_decisions"])

print()
print("Cross-check with experiment summary: PASSED")
print("HTTP status analysis: PASSED")
print("Output:", OUTPUT_EXPERIMENT.relative_to(ROOT))
print("Output:", OUTPUT_MODE.relative_to(ROOT))

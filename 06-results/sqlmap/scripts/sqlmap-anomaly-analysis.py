#!/usr/bin/env python3

import csv
from pathlib import Path
from collections import Counter
from statistics import mean, median, pstdev

ROOT = Path(__file__).resolve().parents[3]
RESULTS = ROOT / "06-results/sqlmap"
TABLES = RESULTS / "tables"

DATA = RESULTS / "data/sqlmap-transactions.csv"

HTTP_SUMMARY = (
    TABLES / "sqlmap-http-status-summary.csv"
)

EXPECTED = {
    "SQL-03": {
        "count": 35,
        "sum": 745,
        "blocked": 0,
        "distribution": {
            5: 3, 10: 14, 25: 2, 30: 15, 90: 1
        }
    },
    "SQL-04": {
        "count": 52,
        "sum": 655,
        "blocked": 0,
        "distribution": {
            5: 6, 10: 33, 15: 8,
            20: 3, 25: 1, 90: 1
        }
    },
    "SQL-05": {
        "count": 26,
        "sum": 315,
        "blocked": 26,
        "distribution": {
            5: 5, 10: 20, 90: 1
        }
    },
    "SQL-06": {
        "count": 21,
        "sum": 270,
        "blocked": 21,
        "distribution": {
            5: 8, 10: 10, 20: 2, 90: 1
        }
    }
}

SCORE_VALUES = [5, 10, 15, 20, 25, 30, 90]


def read_csv(path):

    with path.open(
        newline="", encoding="utf-8"
    ) as f:

        return list(csv.DictReader(f))


def write_csv(path, rows):

    assert rows

    with path.open(
        "x", newline="", encoding="utf-8"
    ) as f:

        writer = csv.DictWriter(
            f, fieldnames=list(rows[0])
        )

        writer.writeheader()
        writer.writerows(rows)


def pct(count, total):

    return f"{count / total * 100:.2f}"


dataset = read_csv(DATA)

http_reference = {
    r["experiment_id"]: r
    for r in read_csv(HTTP_SUMMARY)
}

assert len(dataset) == 134

assert len({
    r["audit_boundary_id"]
    for r in dataset
}) == 134

summary_rows = []
distribution_rows = []
threshold_rows = []


def analyze(scope, group, attack, mode, rows):

    assert rows

    total = len(rows)

    scores = [
        int(r["inbound_anomaly_score"])
        for r in rows
    ]

    distribution = Counter(scores)

    assert all(
        r["blocking_pl"] == "1"
        and r["detection_pl"] == "1"
        and r["inbound_threshold"] == "5"
        and r["outbound_threshold"] == "4"
        and r["inbound_anomaly_score"]
            == r["detection_score"]
        for r in rows
    )

    threshold = 5

    below = sum(
        score < threshold
        for score in scores
    )

    equal = sum(
        score == threshold
        for score in scores
    )

    above = sum(
        score > threshold
        for score in scores
    )

    reached = equal + above

    recorded_reached = sum(
        r["threshold_reached"].lower() == "true"
        for r in rows
    )

    blocked = sum(
        r["blocked"].lower() == "true"
        for r in rows
    )

    reached_not_blocked = sum(
        int(r["inbound_anomaly_score"]) >= threshold
        and r["blocked"].lower() != "true"
        for r in rows
    )

    assert reached == recorded_reached
    assert below + equal + above == total
    assert reached_not_blocked + blocked == reached

    for row in rows:

        if row["waf_mode"] == "On":

            assert row["blocked"].lower() == "true"
            assert row["blocking_rule_id"] == "949110"
            assert row["blocking_phase"] == "2"

            assert int(
                row["blocking_decision_score"]
            ) == int(
                row["inbound_anomaly_score"]
            )

            assert row["nginx_http_status"] == "403"

        else:

            assert row["waf_mode"] == "DetectionOnly"
            assert row["blocked"] == ""
            assert row["nginx_http_status"] in {
                "200", "404"
            }

    common = {
        "scope": scope,
        "group_id": group,
        "attack_type": attack,
        "waf_mode": mode,
        "total_requests": total
    }

    summary_rows.append({
        **common,
        "minimum_score": min(scores),
        "maximum_score": max(scores),
        "score_sum": sum(scores),
        "mean_score": f"{mean(scores):.2f}",
        "median_score": f"{median(scores):.2f}",
        "population_stddev": f"{pstdev(scores):.2f}",
        "unique_score_values": len(distribution)
    })

    for score in SCORE_VALUES:

        count = distribution[score]

        distribution_rows.append({
            **common,
            "anomaly_score": score,
            "request_count": count,
            "request_pct": pct(count, total)
        })

    threshold_rows.append({
        **common,
        "blocking_pl": 1,
        "detection_pl": 1,
        "inbound_threshold": threshold,
        "outbound_threshold": 4,
        "below_threshold": below,
        "equal_to_threshold": equal,
        "above_threshold": above,
        "threshold_reached": reached,
        "threshold_reached_pct": pct(reached, total),
        "verified_blocking_decisions": blocked,
        "verified_blocking_pct": pct(blocked, total),
        "threshold_reached_not_blocked":
            reached_not_blocked
    })

    assert sum(distribution.values()) == total

    assert sum(
        score * count
        for score, count in distribution.items()
    ) == sum(scores)

    print(
        group,
        "| Requests:", total,
        "| Score sum:", sum(scores),
        "| Mean:", f"{mean(scores):.2f}",
        "| Reached:", reached,
        "| Blocked:", blocked,
        "| PASSED"
    )

    return {
        "count": total,
        "sum": sum(scores),
        "blocked": blocked,
        "distribution": dict(distribution)
    }


for experiment, expected in EXPECTED.items():

    selected = [
        r for r in dataset
        if r["experiment_id"] == experiment
    ]

    result = analyze(
        "experiment",
        experiment,
        selected[0]["attack_type"],
        selected[0]["waf_mode"],
        selected
    )

    assert result == expected

    assert result["count"] == int(
        http_reference[experiment]["total_requests"]
    )

    assert result["blocked"] == int(
        http_reference[experiment]
        ["verified_blocking_decisions"]
    )


for mode in ("DetectionOnly", "On"):

    selected = [
        r for r in dataset
        if r["waf_mode"] == mode
    ]

    result = analyze(
        "waf_mode",
        mode,
        "Combined",
        mode,
        selected
    )

    if mode == "DetectionOnly":

        assert result["count"] == 87
        assert result["sum"] == 1400
        assert result["blocked"] == 0

    else:

        assert result["count"] == 47
        assert result["sum"] == 585
        assert result["blocked"] == 47


combined = analyze(
    "combined",
    "ALL",
    "Combined",
    "Combined",
    dataset
)

assert combined["count"] == 134
assert combined["sum"] == 1985
assert combined["blocked"] == 47

assert combined["distribution"] == {
    5: 22,
    10: 77,
    15: 8,
    20: 5,
    25: 3,
    30: 15,
    90: 4
}

assert len(summary_rows) == 7
assert len(distribution_rows) == 49
assert len(threshold_rows) == 7

assert threshold_rows[-1]["below_threshold"] == 0
assert threshold_rows[-1]["equal_to_threshold"] == 22
assert threshold_rows[-1]["above_threshold"] == 112
assert threshold_rows[-1]["threshold_reached"] == 134
assert threshold_rows[-1][
    "threshold_reached_not_blocked"
] == 87

outputs = {
    "sqlmap-anomaly-score-summary.csv":
        summary_rows,
    "sqlmap-anomaly-score-distribution.csv":
        distribution_rows,
    "sqlmap-anomaly-threshold-summary.csv":
        threshold_rows
}

assert all(
    not (TABLES / name).exists()
    for name in outputs
)

print()
print("=" * 60)
print("ANOMALY SCORE ANALYSIS RESULTS")
print("=" * 60)

for name, rows in outputs.items():

    write_csv(TABLES / name, rows)

    print(name, "| Rows:", len(rows))

print()
print("Total requests:", combined["count"])
print("Total anomaly score:", combined["sum"])
print("Threshold reached: 134")
print("Verified blocking decisions: 47")
print("Threshold reached but not blocked: 87")
print("Cross-check with HTTP summary: PASSED")
print("Anomaly score analysis: PASSED")

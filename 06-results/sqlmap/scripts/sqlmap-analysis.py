#!/usr/bin/env python3

import csv
from pathlib import Path
from collections import Counter
import subprocess

ROOT = Path(__file__).resolve().parents[3]

SOURCE = ROOT / "05-experiments/sqlmap"
RESULTS = ROOT / "06-results/sqlmap"

OUTPUT = RESULTS / "data/sqlmap-transactions.csv"

EXPERIMENTS = {
    "SQL-03": {
        "directory": "SQL-03_UNION_DetectionOnly",
        "attack_type": "UNION-based",
        "waf_mode": "DetectionOnly",
        "expected_rows": 35
    },
    "SQL-04": {
        "directory": "SQL-04_Blind_DetectionOnly",
        "attack_type": "Boolean-based blind",
        "waf_mode": "DetectionOnly",
        "expected_rows": 52
    },
    "SQL-05": {
        "directory": "SQL-05_UNION_On",
        "attack_type": "UNION-based",
        "waf_mode": "On",
        "expected_rows": 26
    },
    "SQL-06": {
        "directory": "SQL-06_Blind_On",
        "attack_type": "Boolean-based blind",
        "waf_mode": "On",
        "expected_rows": 21
    }
}

COMMON_COLUMNS = [
    "experiment_id",
    "request_number",
    "audit_boundary_id",
    "http_method",
    "request_uri",
    "http_protocol",
    "matched_rule_ids",
    "matched_crs_rule_ids",
    "crs_rule_occurrences",
    "blocking_pl",
    "detection_pl",
    "inbound_anomaly_score",
    "detection_score",
    "inbound_threshold",
    "outbound_threshold",
    "threshold_reached",
    "nginx_http_status",
    "modsecurity_http_status"
]

BLOCKING_COLUMNS = [
    "blocked",
    "blocking_rule_id",
    "blocking_phase",
    "blocking_decision_score"
]

OUTPUT_COLUMNS = (
    COMMON_COLUMNS
    + BLOCKING_COLUMNS
    + ["attack_type", "waf_mode", "source_file"]
)


def merge_transactions():

    combined = []
    boundary_ids = set()

    print("SQLMAP: Combined Transaction Dataset")
    print("=" * 60)

    for experiment, settings in EXPERIMENTS.items():

        directory = SOURCE / settings["directory"]

        subprocess.run(
            ["sha256sum", "-c", "checksums.sha256"],
            cwd=directory,
            check=True,
            capture_output=True,
            text=True
        )

        path = (
            directory / "analysis"
            / f"{experiment}-transactions.csv"
        )

        with path.open(
            newline="", encoding="utf-8"
        ) as f:

            reader = csv.DictReader(f)
            columns = reader.fieldnames
            rows = list(reader)

        expected_columns = COMMON_COLUMNS.copy()

        if settings["waf_mode"] == "On":
            expected_columns += BLOCKING_COLUMNS

        assert columns == expected_columns, (
            f"{experiment}: Unexpected CSV schema"
        )

        assert len(rows) == settings["expected_rows"]

        for position, row in enumerate(rows, 1):

            assert None not in row
            assert all(v is not None for v in row.values())

            assert row["experiment_id"] == experiment

            assert int(row["request_number"]) == position

            boundary = row["audit_boundary_id"]

            assert boundary
            assert boundary not in boundary_ids

            boundary_ids.add(boundary)

            assert row["blocking_pl"] == "1"
            assert row["detection_pl"] == "1"

            assert row["inbound_threshold"] == "5"
            assert row["outbound_threshold"] == "4"

            assert (
                row["nginx_http_status"]
                == row["modsecurity_http_status"]
            )

            score = int(row["inbound_anomaly_score"])

            assert score == int(row["detection_score"])
            assert score >= 5

            assert row["threshold_reached"].lower() == "true"

            if settings["waf_mode"] == "On":

                assert row["blocked"].lower() == "true"
                assert row["blocking_rule_id"] == "949110"
                assert row["blocking_phase"] == "2"
                assert row["nginx_http_status"] == "403"

                assert int(
                    row["blocking_decision_score"]
                ) == score

            else:

                assert row["nginx_http_status"] in (
                    "200", "404"
                )

                for column in BLOCKING_COLUMNS:
                    row[column] = ""

            row["attack_type"] = settings["attack_type"]
            row["waf_mode"] = settings["waf_mode"]

            row["source_file"] = (
                path.relative_to(ROOT).as_posix()
            )

            combined.append(row)

        print(
            experiment,
            "| Rows:", len(rows),
            "| Schema: OK",
            "| Integrity: OK"
        )

    assert len(combined) == 134
    assert len(boundary_ids) == 134
    assert len(OUTPUT_COLUMNS) == 25

    modes = Counter(
        row["waf_mode"] for row in combined
    )

    statuses = Counter(
        row["nginx_http_status"] for row in combined
    )

    assert modes == {
        "DetectionOnly": 87,
        "On": 47
    }

    assert statuses == {
        "200": 81,
        "404": 6,
        "403": 47
    }

    with OUTPUT.open(
        "x", newline="", encoding="utf-8"
    ) as f:

        writer = csv.DictWriter(
            f, fieldnames=OUTPUT_COLUMNS
        )

        writer.writeheader()
        writer.writerows(combined)

    print()
    print("=" * 60)
    print("FINAL DATASET SUMMARY")
    print("=" * 60)

    print("Source CSV files:", len(EXPERIMENTS))
    print("Total transactions:", len(combined))
    print("Total columns:", len(OUTPUT_COLUMNS))
    print("Unique audit boundary IDs:", len(boundary_ids))

    print()
    print("WAF mode distribution:")

    for mode, count in modes.items():
        print(mode + ":", count)

    print()
    print("HTTP status distribution:")

    for status, count in sorted(statuses.items()):
        print("HTTP " + status + ":", count)

    print()
    print("Dataset verification: PASSED")
    print("Output:", OUTPUT.relative_to(ROOT))


if __name__ == "__main__":
    merge_transactions()

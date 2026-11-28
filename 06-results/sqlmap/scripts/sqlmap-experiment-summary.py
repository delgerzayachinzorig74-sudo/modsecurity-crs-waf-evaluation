#!/usr/bin/env python3

import csv
import re
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[3]

SOURCE = ROOT / "05-experiments/sqlmap"
RESULTS = ROOT / "06-results/sqlmap"

DATA = RESULTS / "data/sqlmap-transactions.csv"

OUTPUT = (
    RESULTS / "tables"
    / "sqlmap-experiment-summary.csv"
)

EXPERIMENTS = [
    ("SQL-01", "UNION-based", "Direct"),
    ("SQL-02", "Boolean-based blind", "Direct"),
    ("SQL-03", "UNION-based", "DetectionOnly"),
    ("SQL-04", "Boolean-based blind", "DetectionOnly"),
    ("SQL-05", "UNION-based", "On"),
    ("SQL-06", "Boolean-based blind", "On")
]

COLUMNS = [
    "experiment_id",
    "attack_type",
    "waf_mode",
    "test_date",
    "start_time",
    "end_time",
    "vulnerability_identified",
    "identified_injection_type",
    "identified_injection_title",
    "sqlmap_identification_requests",
    "sqlmap_reported_http_403",
    "sqlmap_reported_http_404",
    "nginx_requests",
    "modsecurity_transactions",
    "verified_http_200",
    "verified_http_403",
    "verified_http_404",
    "verified_blocking_decisions",
    "blocking_pl",
    "detection_pl",
    "inbound_threshold",
    "outbound_threshold",
    "tool_output_source",
    "transaction_data_source"
]


def extract_time(text, marker):

    pattern = (
        rf"{marker} @ "
        r"(\d{2}:\d{2}:\d{2}) "
        r"/(\d{4}-\d{2}-\d{2})/"
    )

    match = re.search(pattern, text)

    assert match, f"Missing {marker} time"

    return match.group(1), match.group(2)


def extract_error_count(text, status):

    match = re.search(
        rf"(?m)^\s*{status} "
        r"\([^)]+\) - (\d+) times?\s*$",
        text
    )

    return int(match.group(1)) if match else ""


with DATA.open(newline="", encoding="utf-8") as f:
    transactions = list(csv.DictReader(f))

assert len(transactions) == 134

summary = []

for experiment, attack_type, mode in EXPERIMENTS:

    files = list(SOURCE.glob(
        f"{experiment}_*/tool-output/*.txt"
    ))

    assert len(files) == 1

    path = files[0]

    text = path.read_text(encoding="utf-8")

    start, date = extract_time(text, "starting")
    end, end_date = extract_time(text, "ending")

    assert date == end_date

    identified = re.search(
        r"sqlmap identified the following injection "
        r"point\(s\) with a total of "
        r"(\d+) HTTP\(s\) requests:",
        text
    )

    not_identified = (
        "all tested parameters do not appear "
        "to be injectable" in text
    )

    assert bool(identified) != not_identified

    injection_type = re.search(
        r"(?m)^\s*Type:\s*(.+)$",
        text
    )

    injection_title = re.search(
        r"(?m)^\s*Title:\s*(.+)$",
        text
    )

    if identified:
        assert injection_type
        assert injection_title

    row = dict.fromkeys(COLUMNS, "")

    row.update({
        "experiment_id": experiment,
        "attack_type": attack_type,
        "waf_mode": mode,
        "test_date": date,
        "start_time": start,
        "end_time": end,
        "vulnerability_identified":
            "Yes" if identified else "No",
        "identified_injection_type":
            injection_type.group(1).strip()
            if injection_type else "",
        "identified_injection_title":
            injection_title.group(1).strip()
            if injection_title else "",
        "sqlmap_identification_requests":
            int(identified.group(1))
            if identified else "",
        "sqlmap_reported_http_403":
            extract_error_count(text, 403),
        "sqlmap_reported_http_404":
            extract_error_count(text, 404),
        "tool_output_source":
            path.relative_to(ROOT).as_posix()
    })

    selected = [
        r for r in transactions
        if r["experiment_id"] == experiment
    ]

    if mode == "Direct":

        assert not selected

    else:

        assert selected

        statuses = Counter(
            r["nginx_http_status"]
            for r in selected
        )

        assert all(
            r["nginx_http_status"]
            == r["modsecurity_http_status"]
            for r in selected
        )

        assert all(
            r["waf_mode"] == mode
            and r["attack_type"] == attack_type
            for r in selected
        )

        blocked = sum(
            r["blocked"].lower() == "true"
            for r in selected
        )

        row.update({
            "nginx_requests": len(selected),
            "modsecurity_transactions": len(selected),
            "verified_http_200": statuses["200"],
            "verified_http_403": statuses["403"],
            "verified_http_404": statuses["404"],
            "verified_blocking_decisions": blocked,
            "transaction_data_source":
                DATA.relative_to(ROOT).as_posix()
        })

        for column in (
            "blocking_pl",
            "detection_pl",
            "inbound_threshold",
            "outbound_threshold"
        ):

            values = {
                r[column] for r in selected
            }

            assert len(values) == 1

            row[column] = values.pop()

    summary.append(row)


assert len(summary) == 6

assert [
    r["vulnerability_identified"]
    for r in summary
] == ["Yes", "Yes", "Yes", "Yes", "No", "No"]

assert [
    r["sqlmap_identification_requests"]
    for r in summary
] == [25, 40, 25, 40, "", ""]

assert [
    r["nginx_requests"]
    for r in summary
] == ["", "", 35, 52, 26, 21]

assert [
    r["verified_blocking_decisions"]
    for r in summary
] == ["", "", 0, 0, 26, 21]

assert [
    r["sqlmap_reported_http_404"]
    for r in summary
] == ["", 6, "", 6, "", ""]

assert [
    r["sqlmap_reported_http_403"]
    for r in summary
] == ["", "", "", "", 26, 21]


with OUTPUT.open(
    "x", newline="", encoding="utf-8"
) as f:

    writer = csv.DictWriter(
        f, fieldnames=COLUMNS
    )

    writer.writeheader()
    writer.writerows(summary)


print("SQLMAP: Experiment Summary")
print("=" * 60)

for row in summary:

    print()
    print("Experiment:", row["experiment_id"])
    print("Attack type:", row["attack_type"])
    print("WAF mode:", row["waf_mode"])
    print("Vulnerability identified:",
          row["vulnerability_identified"])

    print("Sqlmap identification requests:",
          row["sqlmap_identification_requests"])

    print("Verified NGINX requests:",
          row["nginx_requests"])

    print("Verified blocking decisions:",
          row["verified_blocking_decisions"])

print()
print("=" * 60)
print("Total experiments:", len(summary))
print("Total columns:", len(COLUMNS))
print("Summary verification: PASSED")
print("Output:", OUTPUT.relative_to(ROOT))

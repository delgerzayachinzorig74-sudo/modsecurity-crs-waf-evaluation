#!/usr/bin/env python3

import csv
import re
from pathlib import Path
from collections import Counter, defaultdict

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "05-experiments/sqlmap"
RESULTS = ROOT / "06-results/sqlmap"
TABLES = RESULTS / "tables"

DATA = RESULTS / "data/sqlmap-transactions.csv"

EXPECTED = {
    "SQL-03": (35, 183, 180, 18),
    "SQL-04": (52, 182, 179, 18),
    "SQL-05": (26, 88, 85, 15),
    "SQL-06": (21, 74, 71, 16)
}

GROUP_NAMES = {
    "913": "Scanner Detection",
    "930": "Application Attack LFI",
    "932": "Application Attack RCE",
    "933": "Application Attack PHP",
    "941": "Application Attack XSS",
    "942": "Application Attack SQLi",
    "949": "Inbound Blocking Evaluation"
}


def percentage(count, total):
    return f"{count / total * 100:.2f}"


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


with DATA.open(newline="", encoding="utf-8") as f:
    dataset = list(csv.DictReader(f))

assert len(dataset) == 134

total_occurrences = Counter()
total_requests = Counter()

group_occurrences = Counter()
group_pairs = Counter()
group_requests = Counter()
group_rules = defaultdict(set)

experiment_rows = []
statistics_rows = []

total_custom = 0

for experiment, expected in EXPECTED.items():

    files = list(SOURCE.glob(
        f"{experiment}_*/logs/"
        f"{experiment}-modsec-audit-sanitized.log"
    ))

    assert len(files) == 1

    audit = files[0].read_text(encoding="utf-8")

    transactions = re.findall(
        r'^---?([A-Za-z0-9]+)---?A--\r?\n'
        r'(.*?)^---?\1---?Z--',
        audit,
        re.M | re.S
    )

    selected = [
        r for r in dataset
        if r["experiment_id"] == experiment
    ]

    assert len(transactions) == len(selected)
    assert len(selected) == expected[0]

    occurrences = Counter()
    requests = Counter()
    custom = 0

    for (boundary, body), row in zip(
        transactions, selected
    ):

        assert boundary == row["audit_boundary_id"]

        all_ids = re.findall(
            r'\[id "(\d+)"\]', body
        )

        crs_ids = [
            rule for rule in all_ids
            if rule != "1000001"
        ]

        unique_ids = set(crs_ids)

        assert set(all_ids) == set(
            row["matched_rule_ids"].split(";")
        )

        assert unique_ids == set(
            row["matched_crs_rule_ids"].split(";")
        )

        assert len(crs_ids) == int(
            row["crs_rule_occurrences"]
        )

        assert all(
            rule[:3] in GROUP_NAMES
            for rule in crs_ids
        )

        occurrences.update(crs_ids)
        requests.update(unique_ids)

        custom += all_ids.count("1000001")

        group_occurrences.update(
            rule[:3] for rule in crs_ids
        )

        group_pairs.update(
            rule[:3] for rule in unique_ids
        )

        group_requests.update(
            {rule[:3] for rule in unique_ids}
        )

        for rule in unique_ids:
            group_rules[rule[:3]].add(rule)

    assert sum(occurrences.values()) == expected[1]
    assert sum(requests.values()) == expected[2]
    assert len(occurrences) == expected[3]
    assert custom == expected[0]

    total_occurrences.update(occurrences)
    total_requests.update(requests)
    total_custom += custom

    for rule in sorted(occurrences, key=int):

        experiment_rows.append({
            "experiment_id": experiment,
            "attack_type": selected[0]["attack_type"],
            "waf_mode": selected[0]["waf_mode"],
            "rule_id": rule,
            "rule_group": rule[:3],
            "total_requests": len(selected),
            "rule_occurrences": occurrences[rule],
            "matched_requests": requests[rule],
            "matched_requests_pct": percentage(
                requests[rule], len(selected)
            ),
            "additional_occurrences":
                occurrences[rule] - requests[rule]
        })

    statistics_rows.append({
        "experiment_id": experiment,
        "total_requests": len(selected),
        "unique_crs_rule_ids": len(occurrences),
        "crs_rule_occurrences":
            sum(occurrences.values()),
        "unique_request_rule_pairs":
            sum(requests.values()),
        "additional_occurrences":
            sum(occurrences.values())
            - sum(requests.values()),
        "custom_rule_occurrences": custom
    })

    print(experiment, "| Audit and CSV: PASSED")


assert len(total_occurrences) == 19
assert sum(total_occurrences.values()) == 527
assert sum(total_requests.values()) == 515
assert total_custom == 134

assert total_requests["913100"] == 134
assert total_requests["949110"] == 134
assert total_requests["942100"] == 112

assert total_occurrences["930110"] == 16
assert total_requests["930110"] == 4

rule_rows = []

for rule in sorted(total_occurrences, key=int):

    rule_rows.append({
        "rule_id": rule,
        "rule_group": rule[:3],
        "rule_group_name": GROUP_NAMES[rule[:3]],
        "total_requests": len(dataset),
        "rule_occurrences": total_occurrences[rule],
        "matched_requests": total_requests[rule],
        "matched_requests_pct": percentage(
            total_requests[rule], len(dataset)
        ),
        "additional_occurrences":
            total_occurrences[rule]
            - total_requests[rule]
    })


group_rows = []

for group in sorted(group_occurrences):

    group_rows.append({
        "rule_group": group,
        "rule_group_name": GROUP_NAMES[group],
        "total_requests": len(dataset),
        "unique_rule_ids": len(group_rules[group]),
        "rule_occurrences": group_occurrences[group],
        "unique_request_rule_pairs":
            group_pairs[group],
        "matched_requests": group_requests[group],
        "matched_requests_pct": percentage(
            group_requests[group], len(dataset)
        )
    })


statistics_rows.append({
    "experiment_id": "ALL",
    "total_requests": len(dataset),
    "unique_crs_rule_ids": len(total_occurrences),
    "crs_rule_occurrences":
        sum(total_occurrences.values()),
    "unique_request_rule_pairs":
        sum(total_requests.values()),
    "additional_occurrences":
        sum(total_occurrences.values())
        - sum(total_requests.values()),
    "custom_rule_occurrences": total_custom
})

assert len(rule_rows) == 19
assert len(experiment_rows) == 67
assert len(group_rows) == 7
assert len(statistics_rows) == 5

assert sum(group_occurrences.values()) == 527
assert sum(group_pairs.values()) == 515

assert sum(
    len(rules) for rules in group_rules.values()
) == 19

outputs = {
    "sqlmap-rule-summary.csv": rule_rows,
    "sqlmap-rule-by-experiment.csv": experiment_rows,
    "sqlmap-rule-group-summary.csv": group_rows,
    "sqlmap-rule-statistics.csv": statistics_rows
}

assert all(
    not (TABLES / name).exists()
    for name in outputs
)

print()
print("=" * 60)
print("CRS RULE ANALYSIS RESULTS")
print("=" * 60)

for name, rows in outputs.items():

    write_csv(TABLES / name, rows)

    print(name, "| Rows:", len(rows))

print()
print("Total HTTP requests:", len(dataset))
print("Unique CRS rule IDs:", len(total_occurrences))
print("CRS rule occurrences:",
      sum(total_occurrences.values()))
print("Unique request-rule pairs:",
      sum(total_requests.values()))
print("Additional occurrences:",
      sum(total_occurrences.values())
      - sum(total_requests.values()))
print("Custom rule occurrences:", total_custom)
print("CRS rule groups:", len(group_rows))
print("CRS rule analysis: PASSED")

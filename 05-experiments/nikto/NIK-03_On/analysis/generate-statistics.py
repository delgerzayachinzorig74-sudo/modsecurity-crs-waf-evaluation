from pathlib import Path
from collections import Counter
from statistics import mean, median
import csv
import json

EXP = Path(__file__).resolve().parent.parent
OUT = EXP / "analysis"

with (OUT / "transactions.csv").open(
    encoding="utf-8"
) as f:
    rows = list(csv.DictReader(f))

def save_csv(name, fields, data):
    with (OUT / name).open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.writer(f)
        writer.writerow(fields)
        writer.writerows(data)

    print(f"Created: {name}")

total = len(rows)

audited = [
    r for r in rows
    if r["audit_recorded"] == "YES"
]

backend = [
    r for r in rows
    if r["backend_recorded"] == "YES"
]

# HTTP status distribution

status_counts = Counter(
    r["nginx_http_status"] for r in rows
)

save_csv(
    "http-status-summary.csv",
    [
        "http_status",
        "nginx_count",
        "nginx_percentage",
        "modsecurity_count",
        "apache_count"
    ],
    [
        [
            status,
            count,
            f"{count/total*100:.2f}",
            sum(
                r["modsecurity_http_status"] == status
                for r in rows
            ),
            sum(
                r["apache_http_status"] == status
                for r in rows
            )
        ]
        for status, count in sorted(status_counts.items())
    ]
)

# CRS rule distribution

rules = Counter()

for r in audited:
    rules.update(
        rid for rid in
        r["matched_crs_rule_ids"].split(";")
        if rid
    )

save_csv(
    "crs-rule-summary.csv",
    [
        "rule_id",
        "matched_transactions",
        "percentage_of_audited"
    ],
    [
        [rid, count, f"{count/len(audited)*100:.2f}"]
        for rid, count in sorted(rules.items())
    ]
)

# Anomaly score distribution

scores = [
    int(r["inbound_anomaly_score"])
    for r in audited
]

score_counts = Counter(scores)

save_csv(
    "anomaly-score-distribution.csv",
    ["inbound_score", "count", "percentage"],
    [
        [score, count, f"{count/len(scores)*100:.2f}"]
        for score, count in sorted(score_counts.items())
    ]
)

save_csv(
    "anomaly-score-summary.csv",
    ["metric", "value"],
    [
        ["audited_transactions", len(scores)],
        ["score_sum", sum(scores)],
        ["mean", f"{mean(scores):.4f}"],
        ["median", median(scores)],
        ["minimum", min(scores)],
        ["maximum", max(scores)],
        ["threshold_reached", sum(
            r["threshold_reached"] == "YES"
            for r in audited
        )]
    ]
)

# HTTP protocol distribution

protocols = Counter(
    (
        r["client_http_protocol"],
        r["backend_http_protocol"]
    )
    for r in backend
)

save_csv(
    "http-protocol-summary.csv",
    [
        "client_http_protocol",
        "backend_http_protocol",
        "count"
    ],
    [
        [client, server, count]
        for (client, server), count
        in sorted(protocols.items())
    ]
)

# Nikto findings

report = json.loads(
    (EXP / "tool-output/NIK-03-nikto.json")
    .read_text()
)

assert len(report) == 1

findings = report[0]["vulnerabilities"]

assert len(findings) == 6

save_csv(
    "nikto-findings.csv",
    [
        "finding_number",
        "nikto_id",
        "method",
        "url",
        "message",
        "references"
    ],
    [
        [
            i,
            item.get("id", ""),
            item.get("method", ""),
            item.get("url", ""),
            item.get("msg", ""),
            item.get("references", "")
        ]
        for i, item in enumerate(findings, 1)
    ]
)

# Experiment summary

start = int(
    (EXP / "configuration/start-time-ns.txt")
    .read_text().strip()
)

end = int(
    (EXP / "configuration/end-time-ns.txt")
    .read_text().strip()
)

duration = end - start

assert duration > 0

save_csv(
    "experiment-summary.csv",
    ["metric", "value"],
    [
        ["experiment_id", "NIK-03"],
        ["waf_mode", "On"],
        ["nginx_requests", total],
        ["audit_transactions", len(audited)],
        ["backend_requests", len(backend)],
        ["without_audit_record", total-len(audited)],
        ["nikto_findings", len(findings)],
        ["unique_crs_rules", len(rules)],
        ["crs_rule_occurrences", sum(
            int(r["crs_rule_occurrences"])
            for r in audited
        )],
        ["threshold_reached", sum(
            r["threshold_reached"] == "YES"
            for r in audited
        )],
        ["waf_blocking_actions", sum(
            r["waf_blocked"] == "YES"
            for r in audited
        )],
        ["apache_http_403", sum(
            r["apache_http_status"] == "403"
            for r in backend
        )],
        ["protocol_differences", sum(
            r["client_http_protocol"]
            != r["backend_http_protocol"]
            for r in backend
        )],
        ["wall_clock_duration_ns", duration],
        ["wall_clock_duration_ms",
         f"{duration/1e6:.6f}"]
    ]
)

assert total == 42
assert len(audited) == 36
assert len(backend) == 32
assert rules == {"911100": 4, "949110": 4}
assert score_counts == {0: 32, 5: 4}


assert status_counts == {
    "302": 8,
    "400": 4,
    "403": 5,
    "404": 23,
    "405": 2
}

assert sum(
    r["waf_blocked"] == "YES"
    for r in audited
) == 4

assert sum(
    r["threshold_reached"] == "YES"
    for r in audited
) == 4

assert sum(
    r["apache_http_status"] == "403"
    for r in backend
) == 1

assert protocols == {
    ("HTTP/1.0", "HTTP/1.1"): 19,
    ("HTTP/1.1", "HTTP/1.1"): 13
}

assert Counter(
    r["response_origin"] for r in rows
) == {
    "APACHE": 32,
    "WAF": 4,
    "NGINX_INFERRED": 6
}

assert duration == 779202825

print("\nSTATISTICS GENERATION: PASSED")

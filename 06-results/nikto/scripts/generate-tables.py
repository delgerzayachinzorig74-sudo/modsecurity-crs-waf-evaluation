from pathlib import Path
from collections import Counter
import csv

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
OUT = ROOT / "tables"

MODES = ["Direct", "DetectionOnly", "On"]

def load(name):
    with (DATA / name).open(encoding="utf-8") as f:
        return list(csv.DictReader(f))

def save(name, fields, rows):
    with (OUT / name).open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.writer(f)
        writer.writerow(fields)
        writer.writerows(rows)

    print(f"Created: {name} ({len(rows)} rows)")

summary = {
    r["waf_condition"]: r
    for r in load("experiment-comparison.csv")
}

assert list(summary) == MODES

# Table 01: Experiment summary

metrics = [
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
    "wall_clock_duration_ms"
]

save(
    "table-01-experiment-summary.csv",
    ["metric", *MODES],
    [
        [
            metric,
            *[
                summary[mode][metric] or "N/A"
                for mode in MODES
            ]
        ]
        for metric in metrics
    ]
)

# Table 02: HTTP status distribution

status = load("http-status-comparison.csv")

status_map = {
    (r["http_status"], r["waf_condition"]):
        int(r["client_facing_count"])
    for r in status
}

codes = sorted({
    r["http_status"] for r in status
})

status_table = [
    [
        code,
        *[status_map[(code, mode)] for mode in MODES]
    ]
    for code in codes
]

totals = [
    sum(status_map[(code, mode)] for code in codes)
    for mode in MODES
]

assert totals == [41, 42, 42]

status_table.append(["Total", *totals])

save(
    "table-02-http-status.csv",
    ["http_status", *MODES],
    status_table
)

# Table 03: CRS rules

rules = load("crs-rule-comparison.csv")

rule_map = {
    (r["rule_id"], r["waf_condition"]):
        r["matched_transactions"]
    for r in rules
}

rule_ids = sorted({
    r["rule_id"] for r in rules
})

save(
    "table-03-crs-rules.csv",
    ["rule_id", "DetectionOnly", "On"],
    [
        [
            rid,
            rule_map[(rid, "DetectionOnly")],
            rule_map[(rid, "On")]
        ]
        for rid in rule_ids
    ]
)

# Table 04: Anomaly score distribution

scores = load("anomaly-score-distribution.csv")

score_map = {
    (r["inbound_score"], r["waf_condition"]): r
    for r in scores
}

score_values = sorted(
    {r["inbound_score"] for r in scores},
    key=int
)

save(
    "table-04-anomaly-scores.csv",
    [
        "inbound_score",
        "DetectionOnly_count",
        "DetectionOnly_percentage",
        "On_count",
        "On_percentage"
    ],
    [
        [
            score,
            score_map[(score, "DetectionOnly")]["count"],
            score_map[(score, "DetectionOnly")]["percentage"],
            score_map[(score, "On")]["count"],
            score_map[(score, "On")]["percentage"]
        ]
        for score in score_values
    ]
)

# Table 05: Anomaly score statistics

statistics = load("anomaly-score-summary.csv")

stat_map = {
    (r["metric"], r["waf_condition"]): r["value"]
    for r in statistics
}

stat_metrics = [
    "audited_transactions",
    "score_sum",
    "mean",
    "median",
    "minimum",
    "maximum",
    "threshold_reached"
]

save(
    "table-05-anomaly-statistics.csv",
    ["metric", "DetectionOnly", "On"],
    [
        [
            metric,
            stat_map[(metric, "DetectionOnly")],
            stat_map[(metric, "On")]
        ]
        for metric in stat_metrics
    ]
)

# Table 06: Confirmed blocking actions

blocked = load("blocking-actions.csv")

assert len(blocked) == 4

block_fields = [
    "request_number",
    "http_request",
    "matched_crs_rule_ids",
    "inbound_anomaly_score",
    "inbound_threshold",
    "nginx_http_status",
    "backend_recorded"
]

save(
    "table-06-blocking-actions.csv",
    block_fields,
    [
        [r[field] for field in block_fields]
        for r in blocked
    ]
)

# Table 07: HTTP 403 response origins

transactions = load("transactions.csv")

origins = Counter(
    (r["waf_condition"], r["response_origin"])
    for r in transactions
    if r["nginx_http_status"] == "403"
)

assert origins == {
    ("DetectionOnly", "APACHE"): 1,
    ("On", "APACHE"): 1,
    ("On", "WAF"): 4
}

save(
    "table-07-http-403-origin.csv",
    ["response_origin", *MODES],
    [
        [
            "Apache",
            summary["Direct"]["apache_http_403"],
            origins[("DetectionOnly", "APACHE")],
            origins[("On", "APACHE")]
        ],
        [
            "WAF",
            "N/A",
            origins[("DetectionOnly", "WAF")],
            origins[("On", "WAF")]
        ],
        [
            "Total",
            status_map[("403", "Direct")],
            status_map[("403", "DetectionOnly")],
            status_map[("403", "On")]
        ]
    ]
)

# Table 08: Nikto findings

findings = load("nikto-findings-comparison.csv")

assert len(findings) == 6

save(
    "table-08-nikto-findings.csv",
    ["nikto_id", "message", *MODES],
    [
        [
            r["nikto_id"],
            r["message"],
            *[r[mode] for mode in MODES]
        ]
        for r in findings
    ]
)

# Table 09: HTTP protocol comparison

protocols = load("http-protocol-comparison.csv")

protocol_map = {
    (
        r["client_http_protocol"],
        r["backend_http_protocol"],
        r["waf_condition"]
    ): int(r["count"])
    for r in protocols
}

pairs = sorted({
    (
        r["client_http_protocol"],
        r["backend_http_protocol"]
    )
    for r in protocols
})

protocol_table = [
    [
        client,
        backend,
        protocol_map[(client, backend, "DetectionOnly")],
        protocol_map[(client, backend, "On")]
    ]
    for client, backend in pairs
]

assert sum(r[2] for r in protocol_table) == 36
assert sum(r[3] for r in protocol_table) == 32

save(
    "table-09-http-protocol.csv",
    [
        "client_http_protocol",
        "backend_http_protocol",
        "DetectionOnly",
        "On"
    ],
    protocol_table
)

print()
print("Generated tables: 9")
print("TABLE GENERATION: PASSED")

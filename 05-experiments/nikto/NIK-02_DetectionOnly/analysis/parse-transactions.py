from pathlib import Path
from collections import Counter
from decimal import Decimal
import csv
import re

EXP = Path(__file__).resolve().parent.parent
LOGS = EXP / "logs"

nginx = (
    LOGS / "NIK-02-nginx-access.log"
).read_text()

waf = (
    LOGS / "NIK-02-waf-test-access.log"
).read_text()

audit = (
    LOGS / "NIK-02-modsec-audit-sanitized.log"
).read_text()

apache = (
    LOGS / "NIK-02-apache-docker.log"
).read_text(encoding="utf-8-sig")

def parse_access(content):
    rows = []

    for line in content.splitlines():
        m = re.search(r'"([^"]*)" (\d{3}) ', line)

        if m:
            rows.append(m.groups())

    return rows

def parse_request(request):
    parts = request.split()

    return (
        parts[0] if len(parts) > 0 else "",
        parts[1] if len(parts) > 1 else "",
        parts[2] if len(parts) > 2 else ""
    )

nginx_rows = parse_access(nginx)
apache_rows = parse_access(apache)

waf_rows = [
    dict(re.findall(r'(\w+)="([^"]*)"', line))
    for line in waf.splitlines()
    if line.strip()
]

boundary = re.compile(
    r"^---([A-Za-z0-9]+)---([A-Z])--[ \t]*$",
    re.M
)

parts = boundary.split(audit)
transactions = {}

for i in range(1, len(parts), 3):
    tid, section, content = parts[i:i+3]

    sections = transactions.setdefault(tid, {})

    assert section not in sections

    sections[section] = content.strip()

audit_rows = []

for tid, sections in transactions.items():

    assert all(
        s in sections
        for s in ("A", "B", "F", "H", "Z")
    )

    request = sections["B"].splitlines()[0]

    status = re.search(
        r"HTTP/\S+\s+(\d{3})",
        sections["F"]
    ).group(1)

    h = sections["H"]

    rule_ids = re.findall(r'\[id "(\d+)"\]', h)

    crs_ids = [
        rid for rid in rule_ids
        if rid != "1000001"
    ]

    score_lines = [
        line for line in h.splitlines()
        if "WAF_SCORE_TEST" in line
    ]

    assert len(score_lines) == 1

    scores = dict(re.findall(
        r"\b(blocking_pl|detection_pl|inbound|"
        r"detection|threshold|outbound_threshold)=(\d+)",
        score_lines[0]
    ))

    assert len(scores) == 6

    audit_rows.append({
        "boundary": tid,
        "request": request,
        "status": status,
        "rules": rule_ids,
        "crs_rules": crs_ids,
        "scores": scores,
        "blocked": "Access denied with code" in h
    })

assert len(nginx_rows) == 42
assert len(waf_rows) == 42
assert len(audit_rows) == 36
assert len(apache_rows) == 36

fields = [
    "experiment_id",
    "request_number",
    "audit_transaction_number",
    "audit_boundary_id",
    "http_request",
    "http_method",
    "request_uri",
    "client_http_protocol",
    "backend_http_protocol",
    "nginx_http_status",
    "modsecurity_http_status",
    "apache_http_status",
    "nginx_request_time_ms",
    "audit_recorded",
    "backend_recorded",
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
    "waf_blocked",
    "response_origin"
]

rows = []
position = 0

for n, (request, status) in enumerate(nginx_rows, 1):

    method, uri, protocol = parse_request(request)

    timing = waf_rows[n-1]

    assert timing["status"] == status

    if timing["method"] != "-":
        assert timing["method"] == method

    if timing["uri"] != "-":
        assert timing["uri"] == uri

    row = dict.fromkeys(fields, "")

    row.update({
        "experiment_id": "NIK-02",
        "request_number": n,
        "http_request": request,
        "http_method": method,
        "request_uri": uri,
        "client_http_protocol": protocol,
        "nginx_http_status": status,
        "nginx_request_time_ms": str(
            Decimal(timing["request_time"]) * 1000
        ),
        "audit_recorded": "NO",
        "backend_recorded": "NO",
        "response_origin": "NGINX_INFERRED"
    })

    matched = (
        position < len(audit_rows)
        and audit_rows[position]["request"] == request
        and audit_rows[position]["status"] == status
    )

    if matched:
        a = audit_rows[position]

        backend_request, backend_status = apache_rows[position]

        bm, bu, bp = parse_request(backend_request)

        assert (method, uri, status) == (
            bm, bu, backend_status
        )

        scores = a["scores"]

        row.update({
            "audit_transaction_number": position + 1,
            "audit_boundary_id": a["boundary"],
            "backend_http_protocol": bp,
            "modsecurity_http_status": a["status"],
            "apache_http_status": backend_status,
            "audit_recorded": "YES",
            "backend_recorded": "YES",
            "matched_rule_ids": ";".join(
                sorted(set(a["rules"]), key=int)
            ),
            "matched_crs_rule_ids": ";".join(
                sorted(set(a["crs_rules"]), key=int)
            ),
            "crs_rule_occurrences": len(a["crs_rules"]),
            "blocking_pl": scores["blocking_pl"],
            "detection_pl": scores["detection_pl"],
            "inbound_anomaly_score": scores["inbound"],
            "detection_score": scores["detection"],
            "inbound_threshold": scores["threshold"],
            "outbound_threshold": scores["outbound_threshold"],
            "threshold_reached": (
                "YES" if int(scores["inbound"])
                >= int(scores["threshold"]) else "NO"
            ),
            "waf_blocked": "YES" if a["blocked"] else "NO",
            "response_origin": "APACHE"
        })

        position += 1

    rows.append(row)

assert position == 36

assert [
    r["request_number"] for r in rows
    if r["audit_recorded"] == "NO"
] == [29, 36, 37, 38, 39, 40]

assert Counter(
    r["nginx_http_status"] for r in rows
) == {
    "302": 12,
    "400": 4,
    "403": 1,
    "404": 23,
    "405": 2
}

assert Counter(
    r["inbound_anomaly_score"]
    for r in rows
    if r["audit_recorded"] == "YES"
) == {"0": 32, "5": 4}

assert sum(
    r["threshold_reached"] == "YES"
    for r in rows
) == 4

assert sum(
    r["waf_blocked"] == "YES"
    for r in rows
) == 0

assert sum(
    r["crs_rule_occurrences"]
    for r in rows
    if r["audit_recorded"] == "YES"
) == 8

assert sum(
    r["client_http_protocol"]
    != r["backend_http_protocol"]
    for r in rows
    if r["backend_recorded"] == "YES"
) == 20

output = EXP / "analysis/transactions.csv"

with output.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)

print("========== CSV GENERATION ==========")
print("Output:", output)
print("Rows:", len(rows))
print("Columns:", len(fields))
print("Audit matched:", position)
print("Backend matched:", position)
print("Unmatched NGINX:", len(rows)-position)
print("Threshold reached: 4")
print("WAF blocking actions: 0")
print("Protocol differences: 20")
print("VERIFICATION: PASSED")

#!/usr/bin/env python3

import csv
import re
from pathlib import Path
from decimal import Decimal
from collections import Counter

EXP = Path(__file__).resolve().parents[1]
LOGS = EXP / "logs"
OUTPUT = EXP / "analysis/transactions.csv"

def read_text(path):
    return path.read_text(encoding="utf-8-sig")

def parse_access(path):
    records = []

    for line in read_text(path).splitlines():
        m = re.search(
            r'\] "([^"]*)" (\d{3}) ',
            line
        )

        if m:
            records.append({
                "request": m.group(1),
                "status": int(m.group(2))
            })

    return records

def split_request(request):
    parts = request.split()

    method = parts[0] if parts else ""
    uri = parts[1] if len(parts) >= 2 else ""

    protocol = (
        parts[-1]
        if parts and parts[-1].startswith("HTTP/")
        else ""
    )

    return method, uri, protocol

def normalize(request):
    return re.sub(
        r"\s+HTTP/\d+\.\d+$",
        "",
        request
    )

nginx = parse_access(
    LOGS / "NIK-03-nginx-access.log"
)

apache = parse_access(
    LOGS / "NIK-03-apache-docker.log"
)

waf_access = []

for line in read_text(
    LOGS / "NIK-03-waf-test-access.log"
).splitlines():

    fields = dict(re.findall(
        r'(\w+)="([^"]*)"',
        line
    ))

    assert "status" in fields
    assert "request_time" in fields

    waf_access.append(fields)

text = read_text(
    LOGS / "NIK-03-modsec-audit-sanitized.log"
)

pattern = re.compile(
    r"^---([A-Za-z0-9]+)---([A-Z])--\s*$",
    re.M
)

matches = list(pattern.finditer(text))
transactions = {}

for i, match in enumerate(matches):

    boundary, section = match.groups()

    end = (
        matches[i + 1].start()
        if i + 1 < len(matches)
        else len(text)
    )

    sections = transactions.setdefault(boundary, {})

    assert section not in sections

    sections[section] = text[
        match.end():end
    ].strip()

audit = []

for number, (boundary, sections) in enumerate(
    transactions.items(), 1
):

    assert all(
        s in sections
        for s in ("A", "B", "F", "H", "Z")
    )

    request = sections["B"].splitlines()[0]

    status = int(
        sections["F"].splitlines()[0].split()[1]
    )

    h = sections["H"]

    occurrences = re.findall(
        r'\[id "(\d+)"\]',
        h
    )

    rules = sorted(
        set(occurrences),
        key=int
    )

    crs_occurrences = [
        r for r in occurrences
        if r != "1000001"
    ]

    crs_rules = sorted(
        set(crs_occurrences),
        key=int
    )

    scores = re.findall(
        r"WAF_SCORE_TEST blocking_pl=(\d+)"
        r" detection_pl=(\d+)"
        r" inbound=(\d+)"
        r" detection=(\d+)"
        r" threshold=(\d+)"
        r" outbound_threshold=(\d+)",
        h
    )

    assert len(scores) == 1

    pl, dpl, score, detection, threshold, outbound = map(
        int, scores[0]
    )

    assert (pl, dpl, threshold, outbound) == (1, 1, 5, 4)

    blocked = "Access denied with code" in h

    if blocked:
        assert status == 403
        assert "949110" in crs_rules
        assert "911100" in crs_rules
        assert score >= threshold
        assert "Access denied with code 403 (phase 2)" in h

    audit.append({
        "number": number,
        "boundary": boundary,
        "request": request,
        "status": status,
        "rules": ";".join(rules),
        "crs_rules": ";".join(crs_rules),
        "crs_occurrences": len(crs_occurrences),
        "pl": pl,
        "dpl": dpl,
        "score": score,
        "detection": detection,
        "threshold": threshold,
        "outbound": outbound,
        "blocked": blocked
    })

assert len(nginx) == 42
assert len(waf_access) == 42
assert len(audit) == 36
assert len(apache) == 32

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

audit_index = 0
apache_index = 0

for number, (n, w) in enumerate(
    zip(nginx, waf_access), 1
):

    method, uri, protocol = split_request(
        n["request"]
    )

    assert n["status"] == int(w["status"])

    if w.get("method") not in ("", "-", None):
        assert method == w["method"]

    if w.get("uri") not in ("", "-", None):
        assert uri == w["uri"]

    row = dict.fromkeys(fields, "")

    row.update({
        "experiment_id": "NIK-03",
        "request_number": number,
        "http_request": n["request"],
        "http_method": method,
        "request_uri": uri,
        "client_http_protocol": protocol,
        "nginx_http_status": n["status"],
        "nginx_request_time_ms": str(
            Decimal(w["request_time"]) * 1000
        ),
        "audit_recorded": "NO",
        "backend_recorded": "NO",
        "response_origin": "NGINX_INFERRED"
    })

    if audit_index < len(audit):

        a = audit[audit_index]

        if (
            n["request"],
            n["status"]
        ) == (
            a["request"],
            a["status"]
        ):

            audit_index += 1

            row.update({
                "audit_transaction_number": a["number"],
                "audit_boundary_id": a["boundary"],
                "modsecurity_http_status": a["status"],
                "audit_recorded": "YES",
                "matched_rule_ids": a["rules"],
                "matched_crs_rule_ids": a["crs_rules"],
                "crs_rule_occurrences": a["crs_occurrences"],
                "blocking_pl": a["pl"],
                "detection_pl": a["dpl"],
                "inbound_anomaly_score": a["score"],
                "detection_score": a["detection"],
                "inbound_threshold": a["threshold"],
                "outbound_threshold": a["outbound"],
                "threshold_reached": (
                    "YES"
                    if a["score"] >= a["threshold"]
                    else "NO"
                ),
                "waf_blocked": (
                    "YES" if a["blocked"] else "NO"
                )
            })

            if a["blocked"]:

                row["response_origin"] = "WAF"

            else:

                b = apache[apache_index]
                apache_index += 1

                assert (
                    normalize(a["request"]),
                    a["status"]
                ) == (
                    normalize(b["request"]),
                    b["status"]
                )

                _, _, backend_protocol = split_request(
                    b["request"]
                )

                row.update({
                    "backend_recorded": "YES",
                    "backend_http_protocol": backend_protocol,
                    "apache_http_status": b["status"],
                    "response_origin": "APACHE"
                })

    rows.append(row)

assert audit_index == 36
assert apache_index == 32
assert len(rows) == 42

blocked_positions = [
    r["request_number"]
    for r in rows
    if r["waf_blocked"] == "YES"
]

assert blocked_positions == [34, 35, 41, 42]

unmatched_positions = [
    r["request_number"]
    for r in rows
    if r["audit_recorded"] == "NO"
]

assert unmatched_positions == [29, 36, 37, 38, 39, 40]

assert rows[3]["response_origin"] == "APACHE"
assert rows[3]["nginx_http_status"] == 403
assert rows[3]["waf_blocked"] == "NO"

origins = Counter(
    r["response_origin"] for r in rows
)

assert origins == {
    "APACHE": 32,
    "WAF": 4,
    "NGINX_INFERRED": 6
}

with OUTPUT.open(
    "w",
    newline="",
    encoding="utf-8"
) as f:

    writer = csv.DictWriter(
        f,
        fieldnames=fields
    )

    writer.writeheader()
    writer.writerows(rows)

print("========== NIK-03 TRANSACTION DATA ==========")

print("CSV rows:", len(rows))
print("CSV columns:", len(fields))
print("Audit matched:", audit_index)
print("Backend matched:", apache_index)
print("WAF blocked:", len(blocked_positions))
print("Without audit:", len(unmatched_positions))

print()
print("Response origins:")

for origin, count in sorted(origins.items()):
    print(f"{origin}: {count}")

print()
print("Blocked request positions:", blocked_positions)
print("Without audit positions:", unmatched_positions)

print()
print("Output:", OUTPUT)
print("TRANSACTION PARSING: PASSED")

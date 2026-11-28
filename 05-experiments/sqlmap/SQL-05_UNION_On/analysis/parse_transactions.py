import csv
import re
import sys
from pathlib import Path
from collections import Counter
from statistics import mean, median

access_path = Path(sys.argv[1])
audit_path = Path(sys.argv[2])
output_path = Path(sys.argv[3])

access = access_path.read_text().splitlines()
audit = audit_path.read_text()

transactions = re.findall(
    r'^---?([A-Za-z0-9]+)---?A--\r?\n'
    r'(.*?)'
    r'^---?\1---?Z--',
    audit,
    re.M | re.S
)

if len(access) != 26 or len(transactions) != 26:
    raise ValueError("Unexpected request count")

if len({b for b, _ in transactions}) != 26:
    raise ValueError("Duplicate boundary IDs")

rows = []

for n, (line, (boundary, tx)) in enumerate(
    zip(access, transactions), 1
):
    a = re.search(r'"([^"]+)"\s+(\d{3})\b', line)

    b = re.search(
        r'^---?[A-Za-z0-9]+---?B--\r?\n([^\r\n]+)',
        tx,
        re.M
    )

    f = re.search(
        r'^---?[A-Za-z0-9]+---?F--\r?\n'
        r'HTTP/[0-9.]+\s+(\d{3})',
        tx,
        re.M
    )

    if not all((a, b, f)):
        raise ValueError(f"Parsing error: {n}")

    if a.group(1) != b.group(1):
        raise ValueError(f"Request mismatch: {n}")

    if a.group(2) != f.group(1):
        raise ValueError(f"Status mismatch: {n}")

    method, uri, protocol = b.group(1).split(" ", 2)

    ids = re.findall(r'\[id "(\d+)"\]', tx)

    unique_ids = sorted(set(ids), key=int)

    crs_ids = [
        r for r in unique_ids
        if r != "1000001"
    ]

    score_records = re.findall(
        r'WAF_SCORE_TEST[^"\n]*?'
        r'blocking_pl=(\d+)\s+'
        r'detection_pl=(\d+)\s+'
        r'inbound=(\d+)\s+'
        r'detection=(\d+)\s+'
        r'threshold=(\d+)\s+'
        r'outbound_threshold=(\d+)',
        tx
    )

    if len(score_records) != 1:
        raise ValueError(f"Score record error: {n}")

    bp, dp, inbound, detection, it, ot = map(
        int, score_records[0]
    )

    denied = [
        x for x in tx.splitlines()
        if "Access denied with code 403" in x
    ]

    if len(denied) != 1:
        raise ValueError(f"Blocking record error: {n}")

    blocking_rule = re.search(
        r'\[id "(\d+)"\]', denied[0]
    )

    blocking_phase = re.search(
        r'\(phase (\d+)\)', denied[0]
    )

    decision_score = re.search(
        r'Total Score:\s*(\d+)', denied[0]
    )

    if not all((
        blocking_rule,
        blocking_phase,
        decision_score
    )):
        raise ValueError(f"Blocking parse error: {n}")

    rule = blocking_rule.group(1)
    phase = int(blocking_phase.group(1))
    decision = int(decision_score.group(1))

    if decision != inbound:
        raise ValueError(f"Score mismatch: {n}")

    if (bp, dp, it, ot) != (1, 1, 5, 4):
        raise ValueError(f"Configuration mismatch: {n}")

    if (
        rule != "949110"
        or phase != 2
        or a.group(2) != "403"
        or inbound < it
    ):
        raise ValueError(f"Blocking mismatch: {n}")

    rows.append({
        "experiment_id": "SQL-05",
        "request_number": n,
        "audit_boundary_id": boundary,
        "http_method": method,
        "request_uri": uri,
        "http_protocol": protocol,
        "matched_rule_ids": ";".join(unique_ids),
        "matched_crs_rule_ids": ";".join(crs_ids),
        "crs_rule_occurrences": sum(
            r != "1000001" for r in ids
        ),
        "blocking_pl": bp,
        "detection_pl": dp,
        "inbound_anomaly_score": inbound,
        "detection_score": detection,
        "inbound_threshold": it,
        "outbound_threshold": ot,
        "threshold_reached": inbound >= it,
        "nginx_http_status": int(a.group(2)),
        "modsecurity_http_status": int(f.group(1)),
        "blocked": True,
        "blocking_rule_id": rule,
        "blocking_phase": phase,
        "blocking_decision_score": decision
    })

with output_path.open(
    "x", newline="", encoding="utf-8"
) as out:
    writer = csv.DictWriter(
        out, fieldnames=list(rows[0])
    )
    writer.writeheader()
    writer.writerows(rows)

scores = [
    r["inbound_anomaly_score"] for r in rows
]

print("Experiment: SQL-05")
print("CSV rows:", len(rows))
print("CSV columns:", len(rows[0]))
print("Request sequence: MATCHED")
print("HTTP statuses: MATCHED")
print("Blocking decisions: VERIFIED")
print("Blocked transactions:", sum(
    r["blocked"] for r in rows
))
print("Blocking rule IDs:", dict(Counter(
    r["blocking_rule_id"] for r in rows
)))
print("Blocking phases:", dict(Counter(
    r["blocking_phase"] for r in rows
)))
print("Minimum score:", min(scores))
print("Maximum score:", max(scores))
print("Mean score:", round(mean(scores), 2))
print("Median score:", median(scores))
print("Score distribution:", dict(
    sorted(Counter(scores).items())
))
print("Output:", output_path)

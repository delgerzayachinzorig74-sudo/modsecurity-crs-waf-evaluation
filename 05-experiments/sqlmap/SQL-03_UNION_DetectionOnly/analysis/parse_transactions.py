import csv
import re
import sys
from pathlib import Path
from collections import Counter

access_path = Path(sys.argv[1])
audit_path = Path(sys.argv[2])
output_path = Path(sys.argv[3])

access = access_path.read_text().splitlines()
audit = audit_path.read_text().splitlines()

transactions = []
current = None

for line in audit:
    if re.fullmatch(r'---?[A-Za-z0-9]+---?A--', line):
        if current is not None:
            raise ValueError("Unclosed transaction")
        current = []

    if current is not None:
        current.append(line)

    if re.fullmatch(r'---?[A-Za-z0-9]+---?Z--', line):
        if current is None:
            raise ValueError("Unexpected Section Z")
        transactions.append(current)
        current = None

if current is not None:
    raise ValueError("Incomplete final transaction")

if len(access) != len(transactions):
    raise ValueError("Request counts differ")

rows = []

for n, (access_line, tx) in enumerate(
    zip(access, transactions), 1
):
    content = "\n".join(tx)

    boundary = re.fullmatch(
        r'---?([A-Za-z0-9]+)---?A--', tx[0]
    ).group(1)

    request = next(
        tx[i + 1]
        for i, line in enumerate(tx)
        if re.fullmatch(
            r'---?[A-Za-z0-9]+---?B--', line
        )
    )

    response = next(
        tx[i + 1]
        for i, line in enumerate(tx)
        if re.fullmatch(
            r'---?[A-Za-z0-9]+---?F--', line
        )
    )

    access_match = re.search(
        r'"([^"]+)"\s+(\d{3})\b',
        access_line
    )

    if not access_match:
        raise ValueError(f"Access parse error: {n}")

    if request != access_match.group(1):
        raise ValueError(f"Request mismatch: {n}")

    status = response.split()[1]

    if status != access_match.group(2):
        raise ValueError(f"Status mismatch: {n}")

    method, uri, protocol = request.split(" ", 2)

    ids = re.findall(r'\[id "(\d+)"\]', content)

    unique_ids = sorted(set(ids), key=int)

    crs_ids = [
        r for r in unique_ids
        if r != "1000001"
    ]

    scores = re.findall(
        r'WAF_SCORE_TEST[^"\n]*?'
        r'blocking_pl=(\d+)\s+'
        r'detection_pl=(\d+)\s+'
        r'inbound=(\d+)\s+'
        r'detection=(\d+)\s+'
        r'threshold=(\d+)\s+'
        r'outbound_threshold=(\d+)',
        content
    )

    if len(scores) != 1:
        raise ValueError(f"Score record error: {n}")

    bp, dp, inbound, detection, it, ot = scores[0]

    rows.append({
        "experiment_id": "SQL-03",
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
        "blocking_pl": int(bp),
        "detection_pl": int(dp),
        "inbound_anomaly_score": int(inbound),
        "detection_score": int(detection),
        "inbound_threshold": int(it),
        "outbound_threshold": int(ot),
        "threshold_reached": int(inbound) >= int(it),
        "nginx_http_status": int(status),
        "modsecurity_http_status": int(status)
    })

if len(rows) != 35:
    raise ValueError("Unexpected transaction count")

with output_path.open(
    "x", newline="", encoding="utf-8"
) as f:
    writer = csv.DictWriter(
        f, fieldnames=list(rows[0])
    )
    writer.writeheader()
    writer.writerows(rows)

scores = [
    r["inbound_anomaly_score"] for r in rows
]

print("Experiment: SQL-03")
print("CSV rows:", len(rows))
print("Request sequence: MATCHED")
print("HTTP statuses: MATCHED")
print("Minimum score:", min(scores))
print("Maximum score:", max(scores))
print("Mean score:", round(sum(scores)/len(scores), 2))
print("Score distribution:", dict(sorted(Counter(scores).items())))
print("Output:", output_path)

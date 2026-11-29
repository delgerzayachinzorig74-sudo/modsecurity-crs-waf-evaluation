import csv
import re
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
DIR = ROOT / "05-experiments/validation/http-runner"

with (DIR / "results.csv").open() as f:
    client_rows = [
        row for row in csv.DictReader(f)
        if row["condition"] == "WAF"
    ]

nginx_text = (
    DIR / "logs/nginx-access.log"
).read_text()

audit_text = (
    DIR / "logs/modsecurity-audit.log"
).read_text()

nginx = {}

for line in nginx_text.splitlines():
    fields = dict(re.findall(r'(\w+)="([^"]*)"', line))
    request_id = fields.get("test_id")

    if request_id:
        nginx.setdefault(request_id, []).append(fields)

audit = {}

transactions = re.split(
    r"(?m)^---.*---A--\s*$",
    audit_text
)

for transaction in transactions:
    match = re.search(
        r"(?mi)^X-Test-ID:\s*(\S+)",
        transaction
    )

    if not match:
        continue

    request_id = match.group(1)

    score = re.search(
        r"WAF_SCORE_TEST[^\n]*?\binbound=(\d+)",
        transaction
    )

    audit.setdefault(request_id, []).append({
        "anomaly_score": int(score.group(1)) if score else "",
    })

results = []

for row in client_rows:
    request_id = row["request_id"]

    n = nginx.get(request_id, [])
    a = audit.get(request_id, [])

    matched = len(n) == 1 and len(a) == 1

    nginx_status = n[0].get("status", "") if len(n) == 1 else ""
    score = a[0]["anomaly_score"] if len(a) == 1 else ""

    results.append({
        "request_id": request_id,
        "workers": row["workers"],
        "repeat": row["repeat"],
        "client_status": row["status_code"],
        "nginx_status": nginx_status,
        "elapsed_ms": row["elapsed_ms"],
        "nginx_request_time": (
            n[0].get("request_time", "")
            if len(n) == 1 else ""
        ),
        "anomaly_score": score,
        "nginx_count": len(n),
        "audit_count": len(a),
        "correlation": "PASS" if matched else "FAIL",
        "status_match": (
            "YES" if nginx_status == row["status_code"]
            else "NO"
        ),
    })

output = DIR / "correlated-results.csv"

with output.open("w", newline="") as f:
    writer = csv.DictWriter(
        f, fieldnames=list(results[0].keys())
    )
    writer.writeheader()
    writer.writerows(results)

print("========== CORRELATION SUMMARY ==========")
print("Client WAF requests:", len(client_rows))
print("Matched:", sum(r["correlation"] == "PASS" for r in results))
print("Failed:", sum(r["correlation"] == "FAIL" for r in results))
print("Status matched:", sum(r["status_match"] == "YES" for r in results))
print("Anomaly scores:", dict(Counter(
    r["anomaly_score"] for r in results
)))
print("Output:", output)

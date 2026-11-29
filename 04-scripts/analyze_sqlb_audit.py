import csv
import json
import re
from pathlib import Path
from collections import Counter

base = Path("05-experiments/controlled/SQL-B")
archive = Path.home() / "waf-thesis-archive/SQL-B-server-logs-20261129"

audit = (archive / "modsec-audit-full.log").read_text(
    encoding="utf-8", errors="replace"
)

clients = {}

folders = {
    "DetectionOnly": "waf_detectiononly_10runs_w5",
    "On": "waf_on_10runs_w5",
}

for mode, folder in folders.items():
    for fp in sorted((base / folder).glob("run_*.jsonl")):
        for line in fp.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                clients[r["request_id"]] = (mode, r)

assert len(clients) == 300

transactions = re.split(
    r"(?m)(?=^---[^\r\n]+---A--\r?$)", audit
)

rows = []

for tx in transactions:
    m = re.search(
        r"(?im)^X-Test-ID:[ \t]*([^\r\n]+)", tx
    )

    if not m:
        continue

    rid = m.group(1).strip()

    if rid not in clients:
        continue

    mode, client = clients[rid]

    rules = sorted(set(
        re.findall(r'\[id "(\d+)"\]', tx)
    ), key=int)

    score = re.search(
        r"WAF_SCORE_TEST blocking_pl=(\d+)"
        r" detection_pl=(\d+)"
        r" inbound=(\d+)"
        r" detection=(\d+)"
        r" threshold=(\d+)"
        r" outbound_threshold=(\d+)",
        tx
    )

    status = re.search(
        r"(?m)^HTTP/\S+\s+(\d{3})", tx
    )

    denied = bool(re.search(
        r"Access denied with code 403", tx
    ))

    complete = bool(re.search(
        r"(?m)^---.*---Z--\r?$", tx
    ))

    rows.append({
        "request_id": rid,
        "case_id": client["case_id"],
        "mode": mode,
        "label": client["label"],
        "client_status": client["status_code"],
        "audit_status": int(status.group(1)) if status else "",
        "rule_ids": ";".join(rules),
        "sqli_rule_ids": ";".join(
            r for r in rules if r.startswith("942")
        ),
        "rule_920350": int("920350" in rules),
        "rule_949110": int("949110" in rules),
        "blocking_pl": score.group(1) if score else "",
        "detection_pl": score.group(2) if score else "",
        "inbound_score": score.group(3) if score else "",
        "detection_score": score.group(4) if score else "",
        "inbound_threshold": score.group(5) if score else "",
        "outbound_threshold": score.group(6) if score else "",
        "waf_denied": int(denied),
        "complete_transaction": int(complete),
        "elapsed_ms": client["elapsed_ms"],
    })

assert len(rows) == 300, len(rows)
assert len({r["request_id"] for r in rows}) == 300

rows.sort(key=lambda r: (
    r["mode"], r["case_id"], r["request_id"]
))

out = base / "analysis"
out.mkdir(exist_ok=True)

dest = out / "sql_b_audit_analysis.csv"

with dest.open("w", encoding="utf-8", newline="") as f:
    writer = csv.DictWriter(
        f, fieldnames=list(rows[0])
    )
    writer.writeheader()
    writer.writerows(rows)

print("Total audit records:", len(rows))
print("Complete transactions:",
      sum(r["complete_transaction"] for r in rows))
print("Score records:",
      sum(r["inbound_score"] != "" for r in rows))
print("HTTP status matches:",
      sum(r["client_status"] == r["audit_status"] for r in rows))

for mode in folders:
    for label in ["Attack", "Benign"]:
        group = [
            r for r in rows
            if r["mode"] == mode and r["label"] == label
        ]

        scores = [
            int(r["inbound_score"]) for r in group
            if r["inbound_score"] != ""
        ]

        print(f"\n========== {mode} / {label} ==========")
        print("Requests:", len(group))
        print("WAF denied:", sum(r["waf_denied"] for r in group))
        print("Rule 920350:", sum(r["rule_920350"] for r in group))
        print("Rule 949110:", sum(r["rule_949110"] for r in group))
        print("Score distribution:", dict(sorted(Counter(scores).items())))

        rules = Counter(
            rule
            for r in group
            for rule in r["rule_ids"].split(";")
            if rule
        )

        print("Rule frequencies:")
        for rule, count in sorted(rules.items()):
            print(f"  {rule}: {count}")

print("\nSaved:", dest)

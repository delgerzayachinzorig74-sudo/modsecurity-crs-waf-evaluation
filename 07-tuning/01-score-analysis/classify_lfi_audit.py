from pathlib import Path
from collections import Counter, defaultdict
from urllib.parse import urlsplit
import csv
import json
import re

ROOT = Path("05-experiments/controlled/LFI")
OUT = Path("07-tuning/01-score-analysis")

LOG = (
    Path.home()
    / "waf-thesis-archive"
    / "LFI-server-logs-20261129"
    / "modsec_audit.log"
)

def target(url):
    u = urlsplit(url)
    return u.path + ("?" + u.query if u.query else "")

with (OUT / "lfi_audit_analysis.csv").open(
    newline="", encoding="utf-8"
) as f:
    audit = list(csv.DictReader(f))

parts = re.split(
    r"(?m)^---([A-Za-z0-9]+)---A--[ \t]*\r?$",
    LOG.read_text(errors="replace")
)

transaction_uri = {}

for i in range(1, len(parts), 2):
    txid = parts[i]
    block = parts[i + 1]

    req = re.search(
        r"(?m)^GET (/vulnerabilities/fi/\S*) HTTP/",
        block
    )

    if req:
        transaction_uri[txid] = target(req.group(1))

classified = []
validation = []

for mode, folder in [
    ("DetectionOnly", "waf_detectiononly_10runs_w5"),
    ("On", "waf_on_10runs_w5")
]:

    mapping = defaultdict(set)
    client_counts = Counter()

    for f in sorted((ROOT / folder).glob("run_*.jsonl")):
        for line in f.read_text().splitlines():
            if not line.strip():
                continue

            r = json.loads(line)
            uri = target(r["request_url"])

            mapping[uri].add((
                r["case_id"],
                r["label"].capitalize()
            ))

            client_counts[uri] += 1

    assert all(len(v) == 1 for v in mapping.values())

    server_counts = Counter()
    group = []

    for r in audit:
        if r["mode"] != mode:
            continue

        uri = transaction_uri[r["transaction_id"]]

        assert uri in mapping

        case_id, label = next(iter(mapping[uri]))

        server_counts[uri] += 1

        group.append({
            **r,
            "case_id": case_id,
            "label": label,
            "correlation_method": "uri_group_verified"
        })

    assert client_counts == server_counts
    assert len(group) == 100

    counts = Counter(r["label"] for r in group)

    assert counts["Attack"] == 70
    assert counts["Benign"] == 30

    classified.extend(group)

    validation.append({
        "mode": mode,
        "client_requests": sum(client_counts.values()),
        "audit_transactions": len(group),
        "unique_uri": len(mapping),
        "attack_requests": counts["Attack"],
        "benign_requests": counts["Benign"],
        "uri_counts_match": True,
        "individual_repeat_correlation": False
    })

    print("\nMODE:", mode)
    print("LABELS:", dict(counts))

    for label in ["Attack", "Benign"]:
        scores = Counter(
            int(r["inbound_score"])
            for r in group
            if r["label"] == label
        )

        print(label, "SCORES:", dict(sorted(scores.items())))

def save(name, rows):
    path = OUT / name

    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    print("SAVED:", path, "ROWS:", len(rows))

save("lfi_audit_classified.csv", classified)
save("lfi_correlation_validation.csv", validation)

print("\nTOTAL CLASSIFIED:", len(classified))

from pathlib import Path
from collections import Counter
import csv
import re

OUT = Path("07-tuning/01-score-analysis")
ARCHIVE = Path.home() / "waf-thesis-archive"

with (OUT / "score_master.csv").open(
    newline="", encoding="utf-8"
) as f:
    rows = list(csv.DictReader(f))

for module in ["CMD", "LFI"]:

    log = (
        ARCHIVE
        / f"{module}-server-logs-20261129"
        / "modsec_audit.log"
    )

    parts = re.split(
        r"(?m)^---([A-Za-z0-9]+)---A--[ \t]*\r?$",
        log.read_text(errors="replace")
    )

    evidence = {}

    for i in range(1, len(parts), 2):

        txid = parts[i]
        block = parts[i + 1]

        h = re.search(
            rf"(?ms)^---{re.escape(txid)}---H--\s*\n"
            rf"(.*?)(?=^---{re.escape(txid)}---[A-Z]--|\Z)",
            block
        )

        if not h:
            continue

        audit_h = h.group(1)

        denied = bool(re.search(
            r"Access denied with code 403\b",
            audit_h,
            re.I
        ))

        evidence[txid] = denied

    selected = [
        r for r in rows
        if r["module"] == module
    ]

    assert len(selected) == 200

    for r in selected:

        txid = r["transaction_id"]

        assert txid in evidence, (
            module, txid, "Missing audit evidence"
        )

        r["waf_denied"] = (
            "1" if evidence[txid] else "0"
        )

    print(module, "VERIFIED:", len(selected))

for r in rows:

    rules = set(re.findall(
        r"\b\d{6,7}\b", r["rule_ids"]
    ))

    r["rule_959100"] = (
        "1" if "959100" in rules else "0"
    )

assert len(rows) == 1480

assert all(
    r["waf_denied"] in {"0", "1"}
    for r in rows
)

assert not any(
    r["mode"] == "DetectionOnly"
    and r["waf_denied"] == "1"
    for r in rows
)

def save(name, data):

    path = OUT / name

    with path.open(
        "w", newline="", encoding="utf-8"
    ) as f:

        w = csv.DictWriter(
            f, fieldnames=list(data[0])
        )

        w.writeheader()
        w.writerows(data)

    print("SAVED:", path, "ROWS:", len(data))

save("score_master_verified.csv", rows)

on = [r for r in rows if r["mode"] == "On"]

assert len(on) == 740

summary = []

modules = [
    "SQL-U", "SQL-B", "XSS-R",
    "XSS-S", "CMD", "LFI", "ALL"
]

for module in modules:

    group = [
        r for r in on
        if module == "ALL"
        or r["module"] == module
    ]

    tp = fn = fp = tn = 0

    for r in group:

        blocked = r["waf_denied"] == "1"

        if r["label"] == "Attack":
            tp += int(blocked)
            fn += int(not blocked)

        elif r["label"] == "Benign":
            fp += int(blocked)
            tn += int(not blocked)

    mismatches = sum(
        (int(r["inbound_score"]) >= 5)
        != (r["waf_denied"] == "1")
        for r in group
    )

    result = {
        "module": module,
        "PL": 1,
        "inbound_threshold": 5,
        "outbound_threshold": 4,
        "TP": tp,
        "FN": fn,
        "FP": fp,
        "TN": tn,
        "actual_ABE_pct": round(
            100 * tp / (tp + fn), 4
        ),
        "actual_FPR_pct": round(
            100 * fp / (fp + tn), 4
        ),
        "prediction_mismatches": mismatches
    }

    summary.append(result)
    print(result)

save("actual_blocking_metrics.csv", summary)

print("\n========== OUTBOUND RULE 959100 ==========")

for mode in ["DetectionOnly", "On"]:

    for module in modules[:-1]:

        selected = [
            r for r in rows
            if r["module"] == module
            and r["mode"] == mode
        ]

        print(
            module,
            mode,
            dict(Counter(
                r["rule_959100"]
                for r in selected
            ))
        )

print("\nVERIFICATION COMPLETE")

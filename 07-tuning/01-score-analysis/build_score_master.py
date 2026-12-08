from pathlib import Path
from collections import Counter
import csv
import json
import statistics

ROOT = Path("05-experiments/controlled")
OUT = Path("07-tuning/01-score-analysis")

sources = {
    "SQL-U": ROOT / "SQL-U/analysis/sql_u_audit_analysis.csv",
    "SQL-B": ROOT / "SQL-B/analysis/sql_b_audit_analysis.csv",
    "XSS-R": ROOT / "XSS-R/analysis/xss_r_audit_analysis.csv",
    "XSS-S": ROOT / "XSS-S/analysis/xss_s_audit_analysis.csv",
    "CMD": OUT / "cmd_audit_analysis.csv",
    "LFI": OUT / "lfi_audit_classified.csv"
}

expected = {
    "SQL-U": 150,
    "SQL-B": 150,
    "XSS-R": 120,
    "XSS-S": 120,
    "CMD": 100,
    "LFI": 100
}

def truth(value):
    return str(value).strip().lower() in {
        "1", "true", "yes"
    }

def write_csv(name, rows):
    with (OUT / name).open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(
            f, fieldnames=list(rows[0])
        )
        writer.writeheader()
        writer.writerows(rows)

master = []

for module, path in sources.items():

    with path.open(newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))

    for r in rows:

        mode = r["mode"].strip()

        if mode.lower() == "detectiononly":
            mode = "DetectionOnly"
        elif mode.lower() == "on":
            mode = "On"

        label = r.get("label", "").strip().capitalize()

        master.append({
            "module": module,
            "mode": mode,
            "run_id": r.get("run_id", ""),
            "case_id": r.get("case_id", ""),
            "request_id": r.get("request_id", ""),
            "transaction_id": r.get("transaction_id", ""),
            "label": label,
            "client_status": r.get("client_status", ""),
            "audit_status": r.get("audit_status", ""),
            "elapsed_ms": r.get("elapsed_ms", ""),
            "inbound_score": r.get("inbound_score", ""),
            "detection_score": r.get("detection_score", ""),
            "blocking_pl": r.get("blocking_pl", ""),
            "detection_pl": r.get("detection_pl", ""),
            "inbound_threshold": r.get("inbound_threshold", ""),
            "outbound_threshold": r.get("outbound_threshold", ""),
            "rule_ids": r.get("rule_ids", ""),
            "rule_949110": r.get("rule_949110", ""),
            "rule_959100": r.get("rule_959100", ""),
            "waf_denied": r.get("waf_denied", ""),
            "complete_transaction": r.get(
                "complete_transaction", ""
            ),
            "correlation_method": (
                "uri_group_verified" if module == "LFI"
                else "request_id"
            ),
            "source_file": str(path)
        })

assert len(master) == 1480, len(master)

validation = []

for module in sources:
    for mode in ["DetectionOnly", "On"]:

        group = [
            r for r in master
            if r["module"] == module
            and r["mode"] == mode
        ]

        missing = sum(
            r["inbound_score"] == "" for r in group
        )

        record = {
            "module": module,
            "mode": mode,
            "expected_rows": expected[module],
            "actual_rows": len(group),
            "missing_scores": missing,
            "complete_transactions": sum(
                truth(r["complete_transaction"])
                for r in group
            ),
            "attack_labels": sum(
                r["label"] == "Attack" for r in group
            ),
            "benign_labels": sum(
                r["label"] == "Benign" for r in group
            ),
            "unknown_labels": sum(
                r["label"] not in {"Attack", "Benign"}
                for r in group
            )
        }

        validation.append(record)

        assert len(group) == expected[module], record
        assert missing == 0, record
        assert record["complete_transactions"] == len(group), record

        print(json.dumps(record, ensure_ascii=False))

write_csv("score_master.csv", master)

write_csv("score_master_validation.csv", validation)

distribution = []
summary = []

for module in sources:
    for mode in ["DetectionOnly", "On"]:
        for label in ["All", "Attack", "Benign", "Unknown"]:

            group = [
                r for r in master
                if r["module"] == module
                and r["mode"] == mode
                and (
                    label == "All"
                    or r["label"] == label
                    or (
                        label == "Unknown"
                        and r["label"] not in {"Attack", "Benign"}
                    )
                )
            ]

            scores = [
                int(r["inbound_score"])
                for r in group
                if r["inbound_score"] != ""
            ]

            if not scores:
                continue

            for score, count in sorted(
                Counter(scores).items()
            ):
                distribution.append({
                    "module": module,
                    "mode": mode,
                    "label": label,
                    "inbound_score": score,
                    "frequency": count
                })

            summary.append({
                "module": module,
                "mode": mode,
                "label": label,
                "count": len(scores),
                "min_score": min(scores),
                "max_score": max(scores),
                "mean_score": round(
                    statistics.mean(scores), 2
                ),
                "median_score": statistics.median(scores),
                "score_ge_5": sum(s >= 5 for s in scores)
            })

write_csv("score_distribution.csv", distribution)
write_csv("score_summary.csv", summary)

print("\n========== FINAL SUMMARY ==========")
print("TOTAL AUDIT ROWS:", len(master))
print("DETECTIONONLY:", sum(
    r["mode"] == "DetectionOnly" for r in master
))
print("ON:", sum(
    r["mode"] == "On" for r in master
))
print("MISSING SCORES:", sum(
    r["inbound_score"] == "" for r in master
))
print("UNKNOWN LABELS:", sum(
    r["label"] not in {"Attack", "Benign"}
    for r in master
))
print("SAVED DIRECTORY:", OUT)

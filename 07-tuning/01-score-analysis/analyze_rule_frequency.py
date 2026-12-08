from pathlib import Path
from collections import Counter, defaultdict
import csv
import re

OUT = Path("07-tuning/01-score-analysis")

with (OUT / "score_master.csv").open(
    newline="", encoding="utf-8"
) as f:
    rows = list(csv.DictReader(f))

frequency = Counter()
group_counts = Counter()
patterns = defaultdict(Counter)

for r in rows:

    module = r["module"]
    mode = r["mode"]
    label = r["label"] or "Unknown"
    score = int(r["inbound_score"])

    rules = sorted(set(
        re.findall(r"\b\d{6,7}\b", r["rule_ids"])
    ))

    group_counts[(module, mode, label)] += 1

    for rule in rules:
        frequency[(module, mode, label, rule)] += 1

    patterns[(module, mode, label, score)][
        ";".join(rules)
    ] += 1

results = []

for key, count in sorted(frequency.items()):

    module, mode, label, rule = key
    total = group_counts[(module, mode, label)]

    results.append({
        "module": module,
        "mode": mode,
        "label": label,
        "rule_id": rule,
        "matched_requests": count,
        "total_requests": total,
        "match_rate_pct": round(100 * count / total, 2)
    })

pattern_rows = []

for key, counts in sorted(patterns.items()):

    module, mode, label, score = key

    for rules, count in counts.most_common():
        pattern_rows.append({
            "module": module,
            "mode": mode,
            "label": label,
            "inbound_score": score,
            "rule_ids": rules,
            "frequency": count
        })

def save(name, data):
    path = OUT / name

    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(data[0]))
        w.writeheader()
        w.writerows(data)

    print("SAVED:", path, "ROWS:", len(data))

save("rule_frequency.csv", results)
save("rule_score_patterns.csv", pattern_rows)

print("\n========== BENIGN SCORE 3 ==========")

for r in pattern_rows:
    if (
        r["mode"] == "DetectionOnly"
        and r["label"] == "Benign"
        and r["inbound_score"] == 3
    ):
        print(r)

print("\n========== CMD ATTACK SCORE 3 ==========")

for r in rows:
    if (
        r["module"] == "CMD"
        and r["mode"] == "DetectionOnly"
        and r["label"] == "Attack"
        and int(r["inbound_score"]) == 3
    ):
        print(
            r["case_id"],
            r["inbound_score"],
            r["rule_ids"]
        )

print("\n========== TOP RULES BY MODULE ==========")

for module in sorted(set(r["module"] for r in rows)):

    print("\nMODULE:", module)

    selected = [
        r for r in results
        if r["module"] == module
        and r["mode"] == "DetectionOnly"
        and r["label"] == (
            "Attack"
        )
    ]

    for r in sorted(
        selected,
        key=lambda x: -x["matched_requests"]
    )[:10]:

        print(
            r["rule_id"],
            r["matched_requests"],
            r["match_rate_pct"]
        )

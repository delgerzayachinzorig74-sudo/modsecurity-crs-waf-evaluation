from pathlib import Path
import csv

source = Path(
    "07-tuning/01-score-analysis/score_master.csv"
)

out = Path("07-tuning/02-threshold-evaluation")

with source.open(newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

data = [
    r for r in rows
    if r["mode"] == "DetectionOnly"
    and r["label"] in {"Attack", "Benign"}
]

assert len(data) == 740

modules = ["SQL-U", "SQL-B", "XSS-R", "XSS-S", "CMD", "LFI"]

results = []

for threshold in range(1, 36):

    for module in ["ALL_LABELLED"] + modules:

        group = [
            r for r in data
            if module == "ALL_LABELLED"
            or r["module"] == module
        ]

        tp = fp = tn = fn = 0

        for r in group:
            predicted_block = (
                int(r["inbound_score"]) >= threshold
            )

            if r["label"] == "Attack":
                if predicted_block:
                    tp += 1
                else:
                    fn += 1
            else:
                if predicted_block:
                    fp += 1
                else:
                    tn += 1

        abe = 100 * tp / (tp + fn)
        fpr = 100 * fp / (fp + tn)

        results.append({
            "module": module,
            "paranoia_level": 1,
            "inbound_threshold": threshold,
            "outbound_threshold": 4,
            "attack_requests": tp + fn,
            "benign_requests": fp + tn,
            "TP": tp,
            "FN": fn,
            "FP": fp,
            "TN": tn,
            "predicted_ABE_pct": round(abe, 4),
            "predicted_FPR_pct": round(fpr, 4),
            "method": "inbound_score_simulation"
        })

def save(name, data):
    path = out / name

    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(data[0]))
        w.writeheader()
        w.writerows(data)

    print("SAVED:", path, "ROWS:", len(data))

save("threshold_evaluation_all.csv", results)

overall = [
    r for r in results
    if r["module"] == "ALL_LABELLED"
]

save("threshold_evaluation_overall.csv", overall)

save("threshold_evaluation_by_module.csv", [
    r for r in results
    if r["module"] != "ALL_LABELLED"
])

print("\n========== THRESHOLD EVALUATION ==========")

print("Threshold | TP | FN | FP | TN | ABE | FPR")

for r in overall:
    print(
        r["inbound_threshold"],
        r["TP"], r["FN"], r["FP"], r["TN"],
        r["predicted_ABE_pct"],
        r["predicted_FPR_pct"],
        sep=" | "
    )

print("\nAll six attack subtypes included.")
print("Latency overhead is not estimated.")
print("Results represent inbound score simulation only.")

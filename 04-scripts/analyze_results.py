import csv
from pathlib import Path
from collections import defaultdict
from statistics import mean, median, stdev

ROOT = Path(__file__).resolve().parents[1]
DIR = ROOT / "05-experiments/validation/http-runner"

with (DIR / "results.csv").open() as f:
    rows = list(csv.DictReader(f))

groups = defaultdict(list)

for row in rows:
    if not row["error"] and row["status_code"] == "302":
        key = (row["condition"], int(row["workers"]))
        groups[key].append(float(row["elapsed_ms"]))

summary = []

for (condition, workers), values in sorted(groups.items()):
    summary.append({
        "condition": condition,
        "workers": workers,
        "requests": len(values),
        "mean_ms": round(mean(values), 3),
        "median_ms": round(median(values), 3),
        "min_ms": round(min(values), 3),
        "max_ms": round(max(values), 3),
        "stddev_ms": round(stdev(values), 3)
        if len(values) > 1 else "",
    })

with (DIR / "latency-summary.csv").open("w", newline="") as f:
    writer = csv.DictWriter(
        f, fieldnames=list(summary[0].keys())
    )
    writer.writeheader()
    writer.writerows(summary)

print("========== LATENCY SUMMARY ==========")

for row in summary:
    print(row)

print("\n========== PATH LATENCY DIFFERENCE ==========")

for workers in (1, 5):
    direct = groups[("Direct", workers)]
    waf = groups[("WAF", workers)]

    if direct and waf:
        difference = mean(waf) - mean(direct)
        print(f"Workers {workers}: {difference:.3f} ms")

print("\nOutput:", DIR / "latency-summary.csv")

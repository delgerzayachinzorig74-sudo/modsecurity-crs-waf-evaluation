import csv
import json
from pathlib import Path
from collections import Counter
from statistics import mean, median

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "05-experiments/controlled/XSS-S"
OUT = ROOT / "06-results/XSS-S"

MODES = {
    "Direct": "direct",
    "DetectionOnly": "detectiononly",
    "On": "on",
}

records = []
groups = {}

for mode, folder in MODES.items():
    rows = []

    files = sorted(
        (BASE / "client-results" / folder).glob("run_*.jsonl")
    )

    assert len(files) == 10, f"{mode}: invalid file count"

    for run, path in enumerate(files, 1):
        batch = [
            json.loads(line)
            for line in path.read_text(
                encoding="utf-8"
            ).splitlines()
            if line.strip()
        ]

        assert len(batch) == 12, f"{path}: invalid count"
        assert len({r["case_id"] for r in batch}) == 12

        for row in batch:
            row["mode"] = mode
            row["run"] = run
            row["source_file"] = str(path.relative_to(ROOT))
            rows.append(row)

    assert len(rows) == 120
    assert Counter(r["label"] for r in rows) == {
        "Attack": 70,
        "Benign": 50
    }

    groups[mode] = rows
    records.extend(rows)

assert len(records) == 360
assert len({r["request_id"] for r in records}) == 360

assert all(
    r["response_received"]
    and not r["transport_error"]
    and not r["login_redirect"]
    for r in records
)

OUT.mkdir(parents=True, exist_ok=True)

def write_csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=list(rows[0].keys())
        )
        writer.writeheader()
        writer.writerows(rows)

def latency(rows):
    values = [float(r["elapsed_ms"]) for r in rows]
    return round(mean(values), 3), round(median(values), 3)

# 1. Combined client records
with (OUT / "xss_stored_all_runs.jsonl").open(
    "w", encoding="utf-8"
) as f:
    for row in records:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")

write_csv(OUT / "xss_stored_all_runs.csv", records)

# 2. Mode summary
summary = []

for mode, rows in groups.items():
    attack = [r for r in rows if r["label"] == "Attack"]
    benign = [r for r in rows if r["label"] == "Benign"]

    avg, med = latency(rows)

    summary.append({
        "mode": mode,
        "runs": 10,
        "workers": 5,
        "total_requests": len(rows),
        "attack_requests": len(attack),
        "attack_403": sum(r["status_code"] == 403 for r in attack),
        "attack_200": sum(r["status_code"] == 200 for r in attack),
        "benign_requests": len(benign),
        "benign_200": sum(r["status_code"] == 200 for r in benign),
        "benign_403": sum(r["status_code"] == 403 for r in benign),
        "avg_elapsed_ms": avg,
        "median_elapsed_ms": med,
    })

for name in (
    "xss_s_final_summary.csv",
    "xss_stored_summary.csv"
):
    write_csv(OUT / name, summary)

# 3. Per-case breakdown
breakdown = []

for mode, rows in groups.items():
    for cid in sorted({r["case_id"] for r in rows}):
        subset = [r for r in rows if r["case_id"] == cid]
        statuses = Counter(r["status_code"] for r in subset)
        avg, med = latency(subset)

        assert len(subset) == 10

        breakdown.append({
            "mode": mode,
            "case_id": cid,
            "label": subset[0]["label"],
            "total_requests": len(subset),
            "status_200": statuses[200],
            "status_403": statuses[403],
            "status_other": len(subset) - statuses[200] - statuses[403],
            "avg_elapsed_ms": avg,
            "median_elapsed_ms": med,
        })

assert len(breakdown) == 36

for name in (
    "xss_s_case_breakdown.csv",
    "xss_stored_by_case.csv"
):
    write_csv(OUT / name, breakdown)

# 4. Latency overhead by label
overhead = []

for mode, rows in groups.items():
    for label in ("Attack", "Benign"):
        subset = [r for r in rows if r["label"] == label]
        direct = [
            r for r in groups["Direct"]
            if r["label"] == label
        ]

        values = [float(r["elapsed_ms"]) for r in subset]
        baseline = [float(r["elapsed_ms"]) for r in direct]

        overhead.append({
            "mode": mode,
            "label": label,
            "requests": len(subset),
            "mean_ms": round(mean(values), 3),
            "median_ms": round(median(values), 3),
            "direct_mean_ms": round(mean(baseline), 3),
            "overhead_ms": round(mean(values) - mean(baseline), 3),
        })

write_csv(OUT / "xss_s_latency_overhead.csv", overhead)

print("Total records:", len(records))
print("Unique request IDs:", len({r["request_id"] for r in records}))
print("Summary rows:", len(summary))
print("Case breakdown rows:", len(breakdown))
print("Latency rows:", len(overhead))
print("Result: PASS")

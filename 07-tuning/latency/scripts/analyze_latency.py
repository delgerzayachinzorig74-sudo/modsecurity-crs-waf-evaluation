import csv
import json
import math
import statistics
from collections import Counter
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]

MODES = ["Off", "T04", "T05", "T08"]
MODULES = [
    "SQL-U", "SQL-B", "XSS-R",
    "XSS-S", "CMD", "LFI", "ALL"
]

data = {}
warmups = {}
metadata = {}

def load_jsonl(path):
    return [
        json.loads(line)
        for line in path.read_text().splitlines()
        if line.strip()
    ]

def key(row):
    return (
        row["module"],
        row["case_id"],
        row["repeat"]
    )

print("========== DATA VALIDATION ==========")

for mode in MODES:
    folder = BASE / "results" / mode

    rows = load_jsonl(folder / "measurements.jsonl")
    warm = load_jsonl(folder / "warmup.jsonl")

    meta = json.loads(
        (folder / "metadata.json").read_text()
    )

    assert len(rows) == 500, mode
    assert len(warm) == 75, mode
    assert all(r["valid"] for r in rows), mode
    assert all(r["valid"] for r in warm), mode
    assert all(r["mode"] == mode for r in rows), mode
    assert all(r["workers"] == 1 for r in rows), mode
    assert all(r["elapsed_ms"] >= 0 for r in rows), mode
    assert len(set(map(key, rows))) == 500, mode

    assert meta["workers"] == 1
    assert meta["seed"] == 20261129
    assert meta["invalid_measurements"] == 0
    assert meta["base_url"] == "http://192.168.1.14"

    counts = Counter(
        (r["module"], r["case_id"])
        for r in rows
    )

    assert len(counts) == 25
    assert set(counts.values()) == {20}

    data[mode] = rows
    warmups[mode] = warm
    metadata[mode] = meta

    print(
        f"{mode}: 500 VALID MEASUREMENTS, "
        "75 VALID WARMUPS"
    )

baseline_keys = list(map(key, data["Off"]))

baseline_status = [
    r["status_code"] for r in data["Off"]
]

for mode in MODES:
    assert list(map(key, data[mode])) == baseline_keys

    assert [
        r["status_code"] for r in data[mode]
    ] == baseline_status

    assert list(map(key, warmups[mode])) == \
        list(map(key, warmups["Off"]))

print("IDENTICAL REQUEST SEQUENCE: YES")
print("IDENTICAL HTTP STATUS SEQUENCE: YES")
print("IDENTICAL WARMUP SEQUENCE: YES")
print("TOTAL VALID MEASUREMENTS: 2000")

def get_values(mode, module):
    return [
        float(r["elapsed_ms"])
        for r in data[mode]
        if module == "ALL" or r["module"] == module
    ]

def stats(values):
    values = sorted(values)

    return {
        "requests": len(values),
        "mean_ms": statistics.mean(values),
        "median_ms": statistics.median(values),
        "sd_ms": statistics.stdev(values),
        "p95_ms": values[
            math.ceil(0.95 * len(values)) - 1
        ],
        "min_ms": min(values),
        "max_ms": max(values)
    }

output = []
comparison = []

print("\n========== LATENCY STATISTICS ==========")

for module in MODULES:
    off = stats(get_values("Off", module))

    for mode in MODES:
        s = stats(get_values(mode, module))

        rplo = s["mean_ms"] - off["mean_ms"]

        row = {
            "module": module,
            "mode": mode,
            **{
                k: round(v, 4)
                for k, v in s.items()
            },
            "rplo_ms": round(rplo, 4)
        }

        output.append(row)

        print(
            f"{module:6} {mode:4} "
            f"N={s['requests']:3} "
            f"Mean={s['mean_ms']:8.2f} "
            f"Median={s['median_ms']:8.2f} "
            f"P95={s['p95_ms']:8.2f} "
            f"RPLO={rplo:+8.2f}"
        )

    row = {"module": module}

    for mode in MODES:
        s = stats(get_values(mode, module))

        row[f"{mode.lower()}_mean_ms"] = round(
            s["mean_ms"], 4
        )

        if mode != "Off":
            row[f"{mode.lower()}_rplo_ms"] = round(
                s["mean_ms"] - off["mean_ms"], 4
            )

    comparison.append(row)

outdir = BASE / "analysis"
outdir.mkdir(exist_ok=True)

def save_csv(name, rows):
    path = outdir / name

    with path.open("w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=list(rows[0])
        )
        writer.writeheader()
        writer.writerows(rows)

    print("Saved:", path)

save_csv("latency_statistics_all.csv", output)
save_csv("rplo_comparison_all.csv", comparison)

validation = {
    "modes": MODES,
    "measurements_per_mode": 500,
    "total_measurements": 2000,
    "total_warmup_requests": 300,
    "invalid_measurements": 0,
    "identical_request_sequence": True,
    "identical_http_status_sequence": True,
    "identical_warmup_sequence": True,
    "workers": 1,
    "seed": 20261129
}

(outdir / "latency_validation.json").write_text(
    json.dumps(validation, indent=2)
)

print("\nALL LATENCY MEASUREMENTS VERIFIED")

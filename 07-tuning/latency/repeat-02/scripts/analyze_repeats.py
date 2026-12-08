import csv
import json
import math
import statistics as st
from pathlib import Path
from collections import Counter

BASE = Path(__file__).resolve().parents[2]
OUT = BASE / "repeat-02/analysis"
OUT.mkdir(parents=True, exist_ok=True)

MODULES = [
    "SQL-U", "SQL-B", "XSS-R",
    "XSS-S", "CMD", "LFI", "ALL"
]

data = {}
warmups = {}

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

def signature(rows):
    return [
        (*key(r), r["status_code"])
        for r in rows
    ]

print("========== VALIDATION ==========")

for repeat, root in [
    ("R01", BASE),
    ("R02", BASE / "repeat-02")
]:
    for mode in ["Off", "T05"]:
        folder = root / "results" / mode

        rows = load_jsonl(
            folder / "measurements.jsonl"
        )

        warm = load_jsonl(
            folder / "warmup.jsonl"
        )

        meta = json.loads(
            (folder / "metadata.json").read_text()
        )

        assert len(rows) == 500
        assert len(warm) == 75

        for group in [rows, warm]:
            assert all(r["valid"] for r in group)
            assert all(not r["login_redirect"] for r in group)
            assert all(r["workers"] == 1 for r in group)
            assert all(r["mode"] == mode for r in group)

            assert all(
                math.isfinite(float(r["elapsed_ms"]))
                and float(r["elapsed_ms"]) >= 0
                for r in group
            )

            assert len(set(map(key, group))) == len(group)

        counts = Counter(
            (r["module"], r["case_id"])
            for r in rows
        )

        assert len(counts) == 25
        assert set(counts.values()) == {20}

        assert meta["seed"] == 20261129
        assert meta["workers"] == 1
        assert meta["timeout_s"] == 30
        assert meta["base_url"] == "http://192.168.1.14"
        assert meta["invalid_measurements"] == 0

        data[repeat, mode] = rows
        warmups[repeat, mode] = warm

        print(
            f"{repeat} {mode}: "
            "500 VALID + 75 WARMUP"
        )

reference = signature(data["R01", "Off"])
warm_reference = signature(warmups["R01", "Off"])

for rows in data.values():
    assert signature(rows) == reference

for rows in warmups.values():
    assert signature(rows) == warm_reference

print("IDENTICAL REQUEST AND STATUS SEQUENCES: YES")
print("TOTAL COMPARABLE MEASUREMENTS: 2000")

def values(repeat, mode, module):
    repeats = (
        ["R01", "R02"]
        if repeat == "COMBINED"
        else [repeat]
    )

    return [
        float(r["elapsed_ms"])
        for rep in repeats
        for r in data[rep, mode]
        if module == "ALL" or r["module"] == module
    ]

def stats(vals):
    ordered = sorted(vals)

    return {
        "n": len(vals),
        "mean_ms": round(st.mean(vals), 4),
        "median_ms": round(st.median(vals), 4),
        "sd_ms": round(st.stdev(vals), 4),
        "p95_ms": round(
            ordered[math.ceil(0.95 * len(vals)) - 1],
            4
        ),
        "min_ms": round(min(vals), 4),
        "max_ms": round(max(vals), 4)
    }

details = []
comparison = []

print("\n========== RPLO COMPARISON ==========")

for module in MODULES:
    row = {"module": module}

    for repeat in ["R01", "R02", "COMBINED"]:
        off = values(repeat, "Off", module)
        t05 = values(repeat, "T05", module)

        off_mean = st.mean(off)
        t05_mean = st.mean(t05)
        rplo = t05_mean - off_mean

        for mode, vals in [
            ("Off", off), ("T05", t05)
        ]:
            details.append({
                "module": module,
                "repeat": repeat,
                "mode": mode,
                **stats(vals)
            })

        prefix = repeat.lower()

        row[f"{prefix}_off_mean_ms"] = round(
            off_mean, 4
        )

        row[f"{prefix}_t05_mean_ms"] = round(
            t05_mean, 4
        )

        row[f"{prefix}_rplo_ms"] = round(
            rplo, 4
        )

        print(
            f"{module:6} {repeat:8} "
            f"N={len(off):4} "
            f"Off={off_mean:8.2f} "
            f"T05={t05_mean:8.2f} "
            f"RPLO={rplo:+8.2f}"
        )

    comparison.append(row)

def save_csv(name, rows):
    path = OUT / name

    with path.open("w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=list(rows[0])
        )
        writer.writeheader()
        writer.writerows(rows)

    print("Saved:", path)

save_csv("latency_repeat_statistics.csv", details)
save_csv("rplo_repeat_comparison.csv", comparison)

validation = {
    "repeat_01_order": ["Off", "T05"],
    "repeat_02_order": ["T05", "Off"],
    "measurements_per_mode_per_repeat": 500,
    "total_comparable_measurements": 2000,
    "total_comparable_warmups": 300,
    "invalid_measurements": 0,
    "identical_request_sequence": True,
    "identical_http_status_sequence": True,
    "identical_warmup_sequence": True,
    "workers": 1,
    "seed": 20261129
}

(OUT / "repeat_validation.json").write_text(
    json.dumps(validation, indent=2)
)

print("\nALL REPEAT MEASUREMENTS VERIFIED")

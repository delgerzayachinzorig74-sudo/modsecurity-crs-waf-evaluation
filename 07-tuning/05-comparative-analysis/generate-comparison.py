import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "07-tuning"
OUT = BASE / "05-comparative-analysis"

MODULES = ["SQL-U", "SQL-B", "XSS-R", "XSS-S", "CMD", "LFI"]

SOURCES = {
    "T04": BASE / "04-candidate-tests/T04/analysis/T04-summary.csv",
    "T05": BASE / "01-score-analysis/actual_blocking_metrics.csv",
    "T08": BASE / "04-candidate-tests/T08/analysis/T08-summary.csv",
}

def read_csv(path):
    with path.open(encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

latency = {
    r["module"]: r
    for r in read_csv(
        BASE / "latency/analysis/rplo_comparison_all.csv"
    )
}

repeat = {
    r["module"]: r
    for r in read_csv(
        BASE / "latency/repeat-02/analysis/rplo_repeat_comparison.csv"
    )
}

simulation = {
    int(r["inbound_threshold"]): r
    for r in read_csv(
        BASE / "02-threshold-evaluation/threshold_evaluation_overall.csv"
    )
}

def make_row(config, module, tp, fn, fp, tn):
    threshold = int(config[1:])
    key = config.lower()
    lat = latency[module]

    return {
        "configuration": config,
        "module": module,
        "PL": 1,
        "inbound_threshold": threshold,
        "outbound_threshold": 4,
        "total_requests": tp + fn + fp + tn,
        "attack_requests": tp + fn,
        "benign_requests": fp + tn,
        "TP": tp,
        "FN": fn,
        "FP": fp,
        "TN": tn,
        "ABE_percent": round(100 * tp / (tp + fn), 4),
        "FPR_percent": round(100 * fp / (fp + tn), 4),
        "r01_off_mean_ms": float(lat["off_mean_ms"]),
        "r01_on_mean_ms": float(lat[f"{key}_mean_ms"]),
        "r01_RPLO_ms": float(lat[f"{key}_rplo_ms"]),
        "r02_RPLO_ms": (
            float(repeat[module]["r02_rplo_ms"])
            if config == "T05" else ""
        ),
        "combined_RPLO_ms": (
            float(repeat[module]["combined_rplo_ms"])
            if config == "T05" else ""
        ),
    }

by_module = []
overall = []

for config, path in SOURCES.items():
    source = {
        r["module"]: r
        for r in read_csv(path)
        if r["module"] in MODULES
    }

    assert set(source) == set(MODULES), config

    config_rows = []

    for module in MODULES:
        r = source[module]

        if config == "T05":
            tp, fn, fp, tn = [
                int(r[k]) for k in ("TP", "FN", "FP", "TN")
            ]
        else:
            tp = int(r["attack_blocked"])
            fn = int(r["attack_not_blocked"])
            fp = int(r["benign_false_blocked"])
            tn = int(r["benign_requests"]) - fp

        result = make_row(config, module, tp, fn, fp, tn)
        config_rows.append(result)
        by_module.append(result)

    counts = [
        sum(r[k] for r in config_rows)
        for k in ("TP", "FN", "FP", "TN")
    ]

    result = make_row(config, "ALL", *counts)

    assert result["total_requests"] == 740
    assert result["attack_requests"] == 490
    assert result["benign_requests"] == 250

    predicted = simulation[int(config[1:])]

    for key in ("TP", "FN", "FP", "TN"):
        assert result[key] == int(predicted[key]), (
            config, key
        )

    result["simulation_matched"] = True
    overall.append(result)

write_csv(
    OUT / "threshold-comparison-by-module.csv",
    by_module
)

write_csv(
    OUT / "threshold-comparison-overall.csv",
    overall
)

report = {
    "configurations": 3,
    "modules_per_configuration": 6,
    "module_comparison_rows": len(by_module),
    "total_blocking_test_requests": sum(
        r["total_requests"] for r in overall
    ),
    "simulation_actual_match": all(
        r["simulation_matched"] for r in overall
    ),
    "equal_ABE": len({
        r["ABE_percent"] for r in overall
    }) == 1,
    "equal_FPR": len({
        r["FPR_percent"] for r in overall
    }) == 1,
    "latency_repeats": {
        "T04": 1,
        "T05": 2,
        "T08": 1
    },
    "latency_limitation": (
        "Unequal repeat counts and measurement-order effects. "
        "RPLO alone is insufficient for definitive ranking."
    ),
    "sources": {
        k: str(v.relative_to(ROOT))
        for k, v in SOURCES.items()
    },
    "validation_passed": True
}

(OUT / "comparison-validation.json").write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("========== OVERALL COMPARISON ==========")

for r in overall:
    print(
        r["configuration"],
        "TP:", r["TP"],
        "FN:", r["FN"],
        "FP:", r["FP"],
        "TN:", r["TN"],
        "ABE:", r["ABE_percent"],
        "FPR:", r["FPR_percent"],
        "RPLO R01:", r["r01_RPLO_ms"],
        "RPLO R02:", r["r02_RPLO_ms"],
        "Combined:", r["combined_RPLO_ms"]
    )

print("\n========== VALIDATION ==========")
print(json.dumps(report, indent=2))
print("\nCOMPARISON VALIDATION: PASSED")

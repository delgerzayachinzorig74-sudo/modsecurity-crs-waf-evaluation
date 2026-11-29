import csv
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
DATASET_DIR = ROOT / "03-datasets"

REQUIRED_COLUMNS = [
    "case_id",
    "attack_type",
    "label",
    "variant",
    "method",
    "endpoint",
    "parameter",
    "input_value",
    "encoding",
    "theory_ref",
    "expected_result",
    "validation_status",
]

MODULES = [
    "sql_union",
    "sql_blind",
    "xss_reflected",
    "xss_stored",
    "command_injection",
    "lfi",
]

def main():
    errors = []
    all_ids = []
    labels = Counter()
    validation = Counter()

    for category in ("attacks", "benign"):
        expected_label = (
            "Attack" if category == "attacks" else "Benign"
        )

        for module in MODULES:
            path = DATASET_DIR / category / f"{module}.csv"

            if not path.is_file():
                errors.append(f"Missing file: {path}")
                continue

            with path.open(
                encoding="utf-8-sig", newline=""
            ) as f:
                reader = csv.DictReader(f)

                if not set(REQUIRED_COLUMNS).issubset(reader.fieldnames or []):
                    errors.append(f"Invalid columns: {path}")
                    continue

                rows = list(reader)

            if not rows:
                errors.append(f"Empty dataset: {path}")

            for row in rows:
                case_id = row["case_id"].strip()
                all_ids.append(case_id)
                labels[row["label"]] += 1
                validation[row["validation_status"]] += 1

                if not case_id:
                    errors.append(f"Missing ID: {path}")

                if row["label"] != expected_label:
                    errors.append(f"Invalid label: {case_id}")

                if row["method"] not in ("GET", "POST"):
                    errors.append(f"Invalid method: {case_id}")

                for field in (
                    "endpoint",
                    "parameter",
                    "theory_ref",
                    "expected_result",
                    "validation_status",
                ):
                    if not (row.get(field) or "").strip():
                        errors.append(
                            f"Missing {field}: {case_id}"
                        )

            print(f"{category}/{module}.csv: {len(rows)} cases")

    for case_id, count in Counter(all_ids).items():
        if count > 1:
            errors.append(f"Duplicate ID: {case_id}")

    print("\n========== SUMMARY ==========")
    print("Total cases:", len(all_ids))
    print("Unique IDs:", len(set(all_ids)))
    print("Labels:", dict(labels))
    print("Validation:", dict(validation))
    print("Errors:", len(errors))

    if errors:
        for error in errors:
            print("ERROR:", error)
        raise SystemExit(1)

    print("Dataset structure: PASS")

if __name__ == "__main__":
    main()

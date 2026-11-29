import argparse
import json
from pathlib import Path
from collections import Counter

parser = argparse.ArgumentParser()
parser.add_argument("--input-dir", required=True)
parser.add_argument("--output", required=True)
args = parser.parse_args()

base = Path(args.input_dir)
output = Path(args.output)
records = []
expected_cases = None

for repetition in range(1, 11):
    path = base / f"R{repetition:02d}.jsonl"

    with path.open(encoding="utf-8") as f:
        rows = [
            json.loads(line)
            for line in f
            if line.strip()
        ]

    counts = Counter(r["case_id"] for r in rows)

    if len(rows) != 15 or len(counts) != 15:
        raise ValueError(f"{path}: invalid case count")

    if expected_cases is None:
        expected_cases = set(counts)
    elif set(counts) != expected_cases:
        raise ValueError(f"{path}: case mismatch")

    for row in rows:
        row["repetition"] = repetition
        records.append(row)

ids = [r["request_id"] for r in records]

if len(ids) != len(set(ids)):
    raise ValueError("Duplicate request IDs")

output.parent.mkdir(parents=True, exist_ok=True)

with output.open("x", encoding="utf-8") as f:
    for row in records:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")

print("Total records:", len(records))
print("Unique cases:", len(expected_cases))
print("Unique request IDs:", len(set(ids)))
print("Repetition integrity: OK")
print("Output:", output)

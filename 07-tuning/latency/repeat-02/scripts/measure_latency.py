import argparse
import csv
import getpass
import json
import random
import sys
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[4]

sys.path.insert(0, str(ROOT / "04-scripts"))

from common import send_case_request
from run_lfi_experiment import send_one

BASE = ROOT / "07-tuning/latency/repeat-02"

MODULES = {
    "SQL-U": "sql_union",
    "SQL-B": "sql_blind",
    "XSS-R": "xss_reflected",
    "XSS-S": "xss_stored",
    "CMD": "command_injection",
    "LFI": "lfi"
}

parser = argparse.ArgumentParser()

parser.add_argument(
    "--mode",
    required=True,
    choices=["Off", "T04", "T05", "T08"]
)

parser.add_argument("--base-url", required=True)
parser.add_argument("--runs", type=int, default=20)
parser.add_argument("--warmup", type=int, default=3)
parser.add_argument("--seed", type=int, default=20261129)
parser.add_argument("--timeout", type=float, default=30)

args = parser.parse_args()

cases = []

for module, name in MODULES.items():

    path = BASE / "dataset" / f"{name}.csv"

    with path.open(
        newline="", encoding="utf-8-sig"
    ) as f:

        for case in csv.DictReader(f):

            assert case["label"].lower() == "benign"

            cases.append((module, case))

assert len(cases) == 25

cookie = getpass.getpass("DVWA session cookie: ")

assert cookie.strip(), "Cookie required"

out = BASE / "results" / args.mode
out.mkdir(parents=True, exist_ok=True)

warmup_file = out / "warmup.jsonl"
measure_file = out / "measurements.jsonl"
metadata_file = out / "metadata.json"

for p in [warmup_file, measure_file, metadata_file]:
    if p.exists():
        raise SystemExit(f"File already exists: {p}")

rng = random.Random(args.seed)

def execute(module, case, stage, repeat):

    if module == "LFI":

        r = send_one(
            case,
            args.base_url,
            args.mode,
            cookie,
            args.timeout
        )

    else:

        r = send_case_request(
            base_url=args.base_url,
            case=case,
            mode=args.mode,
            workers=1,
            cookie=cookie,
            timeout=args.timeout
        )

    status = int(r.get("status_code", 0))

    valid_status = (
        status == 200
        or (module == "SQL-B" and status == 404)
    )

    valid = (
        valid_status
        and not r.get("login_redirect", False)
        and not r.get("transport_error", False)
    )

    return {
        "module": module,
        "case_id": case["case_id"],
        "label": "Benign",
        "mode": args.mode,
        "stage": stage,
        "repeat": repeat,
        "workers": 1,
        "request_id": r.get("request_id", ""),
        "status_code": status,
        "elapsed_ms": r["elapsed_ms"],
        "body_len": r.get("body_len"),
        "login_redirect": r.get("login_redirect", False),
        "valid": valid,
        "timestamp_utc": datetime.now(
            timezone.utc
        ).isoformat()
    }

def run_stage(stage, repeats, path):

    invalid = 0
    count = 0

    with path.open("x", encoding="utf-8") as f:

        for repeat in range(1, repeats + 1):

            order = list(cases)
            rng.shuffle(order)

            for module, case in order:

                r = execute(module, case, stage, repeat)

                f.write(json.dumps(r) + "\n")
                f.flush()

                count += 1
                invalid += int(not r["valid"])

                if not r["valid"]:
                    print("INVALID:", r)

                if r["login_redirect"]:
                    raise SystemExit("Session expired")

            print(
                f"{args.mode} {stage} "
                f"{repeat}/{repeats} "
                f"requests={count} invalid={invalid}",
                flush=True
            )

    return count, invalid

started = datetime.now(timezone.utc).isoformat()

warm_count, warm_invalid = run_stage(
    "warmup", args.warmup, warmup_file
)

if warm_invalid:
    raise SystemExit("Warmup failed; inspect results")

count, invalid = run_stage(
    "measurement", args.runs, measure_file
)

metadata = {
    "mode": args.mode,
    "base_url": args.base_url,
    "benign_cases": len(cases),
    "workers": 1,
    "seed": args.seed,
    "timeout_s": args.timeout,
    "warmup_requests": warm_count,
    "measurement_requests": count,
    "invalid_measurements": invalid,
    "started_at": started,
    "ended_at": datetime.now(timezone.utc).isoformat()
}

metadata_file.write_text(
    json.dumps(metadata, indent=2),
    encoding="utf-8"
)

print(json.dumps(metadata, indent=2))
print("MEASUREMENT COMPLETE")

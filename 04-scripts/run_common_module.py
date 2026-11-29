import argparse
from pathlib import Path
from common import load_cases, run_module_cases


def main() -> None:
    parser = argparse.ArgumentParser(description="Run dataset cases concurrently with ThreadPoolExecutor")
    parser.add_argument("--module", required=True)
    parser.add_argument("--dataset-dir", default="03-datasets")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--mode", default="Direct")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--cookie", default="")
    parser.add_argument("--include-benign", action="store_true")
    parser.add_argument("--out-file", required=True)
    args = parser.parse_args()

    ds = Path(args.dataset_dir)
    out = Path(args.out_file)
    all_cases = load_cases(ds / "attacks" / f"{args.module}.csv")
    if args.include_benign:
        all_cases.extend(load_cases(ds / "benign" / f"{args.module}.csv"))

    res = run_module_cases(
        module_name=args.module,
        cases=all_cases,
        base_url=args.base_url,
        mode=args.mode,
        out_file=out,
        workers=args.workers,
        cookie=args.cookie,
    )
    avg_ms = round(sum(float(r["elapsed_ms"]) for r in res) / len(res), 2) if res else 0.0
    batch_ms = res[0]["batch_total_elapsed_ms"] if res else 0.0
    print(
        f"[{args.module}] mode={args.mode} workers={args.workers} "
        f"total={len(res)} avg_req_ms={avg_ms} batch_ms={batch_ms} -> {out}"
    )


if __name__ == "__main__":
    main()

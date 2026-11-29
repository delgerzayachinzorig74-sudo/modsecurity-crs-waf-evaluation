import argparse
import csv
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path


def read_csv_cases(csv_path: Path) -> list[dict]:
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        return [dict(r) for r in csv.DictReader(f) if (r.get("case_id") or "").strip()]


def build_raw_query_url(base_url: str, endpoint: str, param: str, raw_value: str) -> str:
    """
    Preserve exact raw_value in query string so URL-encoded payloads (e.g. %2e%2e%2f)
    are not double-encoded by urllib.parse.urlencode.
    """
    clean_base = base_url.rstrip("/")
    clean_ep = endpoint if endpoint.startswith("/") else f"/{endpoint}"
    sep = "&" if "?" in clean_ep else "?"
    return f"{clean_base}{clean_ep}{sep}{param}={raw_value}"


def send_one(case: dict, base_url: str, mode: str, cookie: str, timeout_s: float) -> dict:
    url = build_raw_query_url(
        base_url=base_url,
        endpoint=case.get("endpoint", "/vulnerabilities/fi/"),
        param=case.get("parameter", "page"),
        raw_value=case.get("input_value", ""),
    )
    headers = {
        "User-Agent": "WAF-Thesis-LFI-Runner/1.0",
    }
    if cookie:
        headers["Cookie"] = cookie

    t0 = time.perf_counter()
    status_code = 0
    body_text = ""
    err_msg = None
    login_redirect = False

    req = urllib.request.Request(url=url, headers=headers, method=case.get("method", "GET").upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            status_code = resp.getcode() or 200
            final_url = resp.geturl() or ""
            body_text = resp.read().decode("utf-8", errors="replace")
            if "login.php" in final_url or "<title>Login :: Damn Vulnerable Web Application" in body_text:
                login_redirect = True
    except urllib.error.HTTPError as e:
        status_code = e.code
        body_text = e.read().decode("utf-8", errors="replace")
        err_msg = f"HTTPError:{e.code}"
    except Exception as e:
        status_code = 0
        err_msg = f"Error:{type(e).__name__}:{e}"

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    snippet = " ".join(body_text.split())[:160]

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "module": "lfi",
        "mode": mode,
        "case_id": case.get("case_id"),
        "label": case.get("label"),
        "variant": case.get("variant"),
        "encoding": case.get("encoding"),
        "input_value": case.get("input_value"),
        "request_url": url,
        "status_code": status_code,
        "elapsed_ms": elapsed_ms,
        "login_redirect": login_redirect,
        "error": err_msg,
        "body_len": len(body_text),
        "body_snippet": snippet,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="LFI experiment runner preserving raw URL encoding")
    parser.add_argument("--dataset-dir", default="03-datasets")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--mode", required=True)
    parser.add_argument("--workers", type=int, default=5)
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--cookie", default="")
    parser.add_argument("--include-benign", action="store_true")
    parser.add_argument("--benign-only", action="store_true")
    parser.add_argument("--out-file", required=True)
    args = parser.parse_args()

    ds = Path(args.dataset_dir)
    cases: list[dict] = []
    if not args.benign_only:
        cases.extend(read_csv_cases(ds / "attacks" / "lfi.csv"))
    if args.include_benign or args.benign_only:
        cases.extend(read_csv_cases(ds / "benign" / "lfi.csv"))

    batch_t0 = time.perf_counter()
    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = [
            pool.submit(send_one, c, args.base_url, args.mode, args.cookie, args.timeout)
            for c in cases
        ]
        for fut in as_completed(futs):
            results.append(fut.result())

    batch_ms = round((time.perf_counter() - batch_t0) * 1000.0, 2)
    for r in results:
        r["batch_total_elapsed_ms"] = batch_ms

    out_path = Path(args.out_file)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for r in results:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    avg_ms = round(sum(float(r["elapsed_ms"]) for r in results) / len(results), 2) if results else 0.0
    print(f"[lfi] mode={args.mode} workers={args.workers} total={len(results)} avg_req_ms={avg_ms} batch_ms={batch_ms} -> {out_path}")


if __name__ == "__main__":
    main()

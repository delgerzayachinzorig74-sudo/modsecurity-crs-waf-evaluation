import csv
import json
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional
from urllib.parse import urljoin
import urllib.request
import urllib.error
import urllib.parse


DEFAULT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}


def load_cases(csv_path: Path) -> List[Dict[str, str]]:
    if not csv_path.exists():
        return []
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        return [dict(row) for row in reader if row.get("case_id")]


def send_case_request(
    base_url: str,
    case: Dict[str, str],
    mode: str,
    workers: int,
    cookie: str = "",
    timeout: float = 30.0,
) -> Dict[str, object]:
    method = (case.get("method") or "GET").strip().upper()
    endpoint = (case.get("endpoint") or "/").strip()
    param = (case.get("parameter") or "").strip()
    val = case.get("input_value") or ""
    encoding = (case.get("encoding") or "none").strip()

    payload_val = urllib.parse.unquote(val) if encoding == "url_encoded" else val
    target_url = urljoin(base_url.rstrip("/") + "/", endpoint.lstrip("/"))
    data_bytes: Optional[bytes] = None

    # DVWA SQLi / Blind SQLi GET модулиудад Submit=Submit параметрийг хамт илгээнэ
    extra_get_params: List[str] = []
    if method == "GET" and ("/vulnerabilities/sqli/" in endpoint or "/vulnerabilities/sqli_blind/" in endpoint):
        extra_get_params.append("Submit=Submit")

    if method == "GET":
        parts = []
        if param:
            parts.append(f"{urllib.parse.quote(param)}={urllib.parse.quote(payload_val, safe='')}")
        parts.extend(extra_get_params)
        if parts:
            sep = "&" if "?" in target_url else "?"
            target_url = f"{target_url}{sep}{'&'.join(parts)}"
    else:
        form_data = {param: payload_val} if param else {}

        if method == "POST" and "/vulnerabilities/exec/" in endpoint:
            form_data["Submit"] = "Submit"

        if method == "POST" and "/vulnerabilities/xss_s/" in endpoint:
            form_data.setdefault("txtName", "TestUser")
            form_data.setdefault("mtxMessage", "Test comment")
            form_data["btnSign"] = "Sign Guestbook"

        data_bytes = urllib.parse.urlencode(form_data).encode("utf-8")

    headers = dict(DEFAULT_HEADERS)
    if method != "GET":
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if cookie:
        headers["Cookie"] = cookie

    req_id = f"{case['case_id']}-{uuid.uuid4().hex[:8]}"
    headers["X-Test-ID"] = req_id
    started_at = datetime.now(timezone.utc).isoformat()
    t0 = time.perf_counter()

    status_code = 0
    final_url = ""
    transport_error = False
    body_text = ""
    error_msg = ""

    try:
        req = urllib.request.Request(target_url, data=data_bytes, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status_code = resp.getcode()
            final_url = resp.geturl()
            body_text = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        status_code = e.code
        final_url = e.geturl()
        body_text = e.read().decode("utf-8", errors="replace")
        error_msg = f"HTTPError:{e.code}"
    except Exception as e:
        transport_error = True
        error_msg = f"Error:{type(e).__name__}:{e}"

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    ended_at = datetime.now(timezone.utc).isoformat()

    pre_matches = re.findall(r"<pre>(.*?)</pre>", body_text, flags=re.S | re.I)
    pre_text = " | ".join(re.sub(r"<[^>]+>", " ", " ".join(m.split())) for m in pre_matches)

    return {
        "request_id": req_id,
        "case_id": case.get("case_id", ""),
        "attack_type": case.get("attack_type", ""),
        "label": case.get("label", ""),
        "variant": case.get("variant", ""),
        "method": method,
        "endpoint": endpoint,
        "parameter": param,
        "input_value": val,
        "encoding": encoding,
        "mode": mode,
        "workers": workers,
        "status_code": status_code,
        "final_url": final_url,
        "redirected": bool(final_url and final_url != target_url),
        "login_redirect": "login.php" in final_url.lower(),
        "transport_error": transport_error,
        "response_received": status_code > 0,
        "elapsed_ms": elapsed_ms,
        "error": error_msg,
        "started_at": started_at,
        "ended_at": ended_at,
        "body_len": len(body_text),
        "pre_text": pre_text[:500],
        "body_sample": body_text[:400],
    }


def run_module_cases(
    module_name: str,
    cases: List[Dict[str, str]],
    base_url: str,
    mode: str,
    out_file: Path,
    workers: int = 1,
    cookie: str = "",
    verifier: Optional[Callable[[Dict[str, str], Dict[str, object]], bool]] = None,
) -> List[Dict[str, object]]:
    out_file.parent.mkdir(parents=True, exist_ok=True)
    results: List[Dict[str, object]] = []
    max_w = max(1, int(workers))
    batch_t0 = time.perf_counter()

    with ThreadPoolExecutor(max_workers=max_w) as pool:
        future_map = {
            pool.submit(send_case_request, base_url, c, mode, max_w, cookie): c
            for c in cases
        }
        for fut in as_completed(future_map):
            case = future_map[fut]
            rec = fut.result()
            rec["module"] = module_name
            rec["mechanism_matched"] = bool(verifier(case, rec)) if verifier else None
            results.append(rec)

    batch_elapsed_ms = round((time.perf_counter() - batch_t0) * 1000.0, 2)
    for r in results:
        r["batch_total_elapsed_ms"] = batch_elapsed_ms

    results.sort(key=lambda r: (r["case_id"], r["started_at"]))
    with out_file.open("x", encoding="utf-8") as f:
        for r in results:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    return results

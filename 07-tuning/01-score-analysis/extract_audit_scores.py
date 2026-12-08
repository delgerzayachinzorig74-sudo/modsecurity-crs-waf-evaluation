from pathlib import Path
from collections import Counter
from datetime import datetime
import csv
import json
import re

ROOT = Path("05-experiments/controlled")
ARCHIVE = Path.home() / "waf-thesis-archive"
OUT = Path("07-tuning/01-score-analysis")

def read_audit(module):
    path = (
        ARCHIVE
        / f"{module}-server-logs-20261129"
        / "modsec_audit.log"
    )

    text = path.read_text(errors="replace")

    parts = re.split(
        r"(?m)^---([A-Za-z0-9]+)---A--[ \t]*\r?$",
        text
    )

    records = []

    for i in range(1, len(parts), 2):
        txid = parts[i]
        block = parts[i + 1]

        timestamp = re.search(
            r"\[(\d{2}/[A-Za-z]{3}/\d{4}:"
            r"\d{2}:\d{2}:\d{2} [+-]\d{4})\]",
            block
        )

        if not timestamp:
            continue

        sections = re.split(
            rf"(?m)^---{re.escape(txid)}---"
            r"([A-Z])--[ \t]*\r?$",
            block
        )

        section = dict(zip(sections[1::2],
                           sections[2::2]))

        request = section.get("B", "")
        response = section.get("F", "")
        audit = section.get("H", "")

        rid = re.search(
            r"(?mi)^X-Test-ID:[ \t]*([^\r\n]+)",
            request
        )

        status = re.search(
            r"(?m)^HTTP/\S+\s+(\d{3})",
            response
        )

        score_messages = []

        for line in audit.splitlines():
            if '[id "1000001"]' in line:
                msg = re.search(
                    r'\[msg "([^"]*)"\]', line
                )
                if msg:
                    score_messages.append(msg.group(1))

        values = {}

        if len(score_messages) == 1:
            values = dict(re.findall(
                r"(\w+)=(\d+)",
                score_messages[0]
            ))

        rules = sorted(set(re.findall(
            r'\[id "(\d+)"\]', audit
        )))

        records.append({
            "transaction_id": txid,
            "timestamp_local": timestamp.group(1),
            "request_id": rid.group(1).strip()
                          if rid else "",
            "is_lfi": bool(re.search(
                r"(?m)^GET /vulnerabilities/fi/[? ]",
                request
            )),
            "audit_status": status.group(1)
                            if status else "",
            "inbound_score": values.get("inbound", ""),
            "detection_score": values.get("detection", ""),
            "blocking_pl": values.get("blocking_pl", ""),
            "detection_pl": values.get("detection_pl", ""),
            "inbound_threshold": values.get("threshold", ""),
            "outbound_threshold": values.get(
                "outbound_threshold", ""
            ),
            "score_message_count": len(score_messages),
            "rule_ids": ";".join(rules),
            "rule_949110": int("949110" in rules),
            "rule_959100": int("959100" in rules),
            "complete_transaction": int("Z" in section)
        })

    return records

def write_csv(name, rows):
    if not rows:
        raise RuntimeError(f"No rows: {name}")

    path = OUT / name

    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=list(rows[0])
        )
        writer.writeheader()
        writer.writerows(rows)

    print("SAVED:", path)
    print("ROWS:", len(rows))

# CMD: exact request ID correlation

cmd_records = read_audit("CMD")

id_counts = Counter(
    r["request_id"] for r in cmd_records
    if r["request_id"]
)

index = {
    r["request_id"]: r
    for r in cmd_records
    if r["request_id"]
}

cmd_rows = []

for mode, folder in [
    ("DetectionOnly", "waf_detectiononly_10runs_w5_t30"),
    ("On", "waf_on_10runs_w5_t30")
]:
    for f in sorted(
        (ROOT / "CMD" / folder).glob("run_*.jsonl")
    ):
        for line in f.read_text().splitlines():
            if not line.strip():
                continue

            client = json.loads(line)
            rid = client["request_id"]

            if id_counts[rid] != 1:
                raise RuntimeError(
                    f"Invalid CMD correlation: {rid}"
                )

            cmd_rows.append({
                "module": "CMD",
                "mode": mode,
                "run_id": f.stem,
                "case_id": client["case_id"],
                "label": client["label"],
                "client_status": client["status_code"],
                "elapsed_ms": client["elapsed_ms"],
                **index[rid]
            })

assert len(cmd_rows) == 200
write_csv("cmd_audit_analysis.csv", cmd_rows)

# LFI: server-side mode grouping
# Individual client correlation is not assumed.

lfi_records = read_audit("LFI")
lfi_rows = []

windows = {
    "DetectionOnly": (
        "2026-11-29 23:31:14",
        "2026-11-29 23:31:30"
    ),
    "On": (
        "2026-11-29 23:31:59",
        "2026-11-29 23:32:12"
    )
}

for mode, (start, end) in windows.items():

    selected = []

    for r in lfi_records:
        if not r["is_lfi"]:
            continue

        ts = datetime.strptime(
            r["timestamp_local"],
            "%d/%b/%Y:%H:%M:%S %z"
        ).strftime("%Y-%m-%d %H:%M:%S")

        if start <= ts <= end:
            selected.append({
                "module": "LFI",
                "mode": mode,
                "correlation_method": "server_time_window",
                **r
            })

    print("LFI", mode, "SELECTED:", len(selected))

    if len(selected) != 100:
        raise RuntimeError(
            "LFI time window requires verification"
        )

    lfi_rows.extend(selected)

assert len(lfi_rows) == 200
write_csv("lfi_audit_analysis.csv", lfi_rows)

# Validation

for name, rows in [
    ("CMD", cmd_rows),
    ("LFI", lfi_rows)
]:
    print("\n==========", name, "==========")

    for mode in ["DetectionOnly", "On"]:
        group = [r for r in rows if r["mode"] == mode]

        print("\nMODE:", mode)
        print("ROWS:", len(group))
        print("COMPLETE:", sum(
            r["complete_transaction"] for r in group
        ))
        print("MISSING SCORE:", sum(
            r["inbound_score"] == "" for r in group
        ))
        print("SCORE DISTRIBUTION:", dict(Counter(
            r["inbound_score"] for r in group
        )))
        print("HTTP STATUS:", dict(Counter(
            r["audit_status"] for r in group
        )))
        print("RULE 949110:", sum(
            r["rule_949110"] for r in group
        ))
        print("RULE 959100:", sum(
            r["rule_959100"] for r in group
        ))

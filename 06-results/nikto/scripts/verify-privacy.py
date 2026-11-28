from pathlib import Path
from datetime import datetime
from collections import Counter
import re

ROOT = Path(__file__).resolve().parents[3]

roots = [
    ROOT / "02-configurations/nikto",
    ROOT / "05-experiments/nikto",
    ROOT / "06-results/nikto"
]

report = (
    ROOT / "06-results/nikto/verification/privacy-verification.txt"
)

script = Path(__file__).resolve()

known_report = (
    "05-experiments/nikto/NIK-03_On/"
    "evidence/privacy-verification.txt"
)

patterns = {
    "PHP session value": re.compile(
        r"(?i)PHPSESSID=[a-z0-9]{8,}"
    ),
    "Authorization value": re.compile(
        r"(?im)^[ \t]*Authorization:[ \t]*(?:Basic|Bearer)[ \t]+\S+"
    ),
    "Proxy authorization value": re.compile(
        r"(?im)^[ \t]*Proxy-Authorization:[ \t]*(?:Basic|Bearer)[ \t]+\S+"
    ),
    "Bearer token": re.compile(
        r"(?i)\bBearer[ \t]+[a-z0-9._-]{20,}"
    ),
    "Password assignment": re.compile(
        r"""(?i)\bpassword\s*[:=]\s*["']?[^\s"'<>]{4,}"""
    ),
    "API key assignment": re.compile(
        r"""(?i)\bapi[_-]?key\s*[:=]\s*["']?[a-z0-9_-]{12,}"""
    ),
    "Access token assignment": re.compile(
        r"""(?i)\baccess[_-]?token\s*[:=]\s*["']?[a-z0-9._-]{12,}"""
    ),
    "Private key": re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
    )
}

cookie_pattern = re.compile(
    r"(?im)^[ \t]*(Cookie|Set-Cookie)[ \t]*:[ \t]*([^\r\n]*)"
)

counts = Counter()
encodings = Counter()

matches = []
raw_audits = []
decode_errors = []
binary_files = []
verified_exceptions = []
administrative_exclusions = []

scanned = 0

def add_match(path, line, category):
    counts[category] += 1
    matches.append(f"{path}:{line}: {category}")

for root in roots:

    assert root.is_dir(), f"Missing directory: {root}"

    for path in sorted(root.rglob("*")):

        if not path.is_file():
            continue

        relative = path.relative_to(ROOT).as_posix()

        if path.name.endswith("-audit-full.log"):
            raw_audits.append(relative)

        if path in (report, script):
            administrative_exclusions.append(relative)
            continue

        if path.suffix.lower() in {".png", ".pdf"}:
            binary_files.append(relative)
            continue

        raw = path.read_bytes()

        try:
            if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                content = raw.decode("utf-16")
                encoding = "UTF-16"
            elif raw.startswith(b"\xef\xbb\xbf"):
                content = raw.decode("utf-8-sig")
                encoding = "UTF-8 BOM"
            else:
                content = raw.decode("utf-8")
                encoding = "UTF-8"

        except UnicodeDecodeError:
            decode_errors.append(relative)
            continue

        scanned += 1
        encodings[encoding] += 1

        for match in cookie_pattern.finditer(content):

            header = match.group(1).lower()
            value = match.group(2).strip()

            line = content.count(
                "\n", 0, match.start()
            ) + 1

            if value == "[REDACTED]" or not value:
                continue

            if (
                relative == known_report
                and value == "0"
                and (
                    (line == 10 and header == "cookie")
                    or
                    (line == 11 and header == "set-cookie")
                )
            ):
                verified_exceptions.append(
                    f"{relative}:{line}: verified count"
                )
                continue

            category = (
                "Unredacted Cookie"
                if header == "cookie"
                else "Unredacted Set-Cookie"
            )

            add_match(relative, line, category)

        for category, pattern in patterns.items():

            for match in pattern.finditer(content):

                line = content.count(
                    "\n", 0, match.start()
                ) + 1

                add_match(relative, line, category)

passed = (
    not matches
    and not raw_audits
    and not decode_errors
)

lines = [
    datetime.now().astimezone().isoformat(),
    "",
    "NIKTO FINAL PRIVACY VERIFICATION",
    "",
    f"Text files scanned: {scanned}",
    f"UTF-8 files: {encodings['UTF-8']}",
    f"UTF-8 BOM files: {encodings['UTF-8 BOM']}",
    f"UTF-16 files: {encodings['UTF-16']}",
    f"Binary files excluded: {len(binary_files)}",
    f"Administrative exclusions: {len(administrative_exclusions)}",
    f"Text decoding errors: {len(decode_errors)}",
    f"Raw audit files: {len(raw_audits)}",
    "",
    "========== SENSITIVE PATTERN COUNTS =========="
]

for category in [
    "Unredacted Cookie",
    "Unredacted Set-Cookie",
    *patterns
]:
    lines.append(f"{category}: {counts[category]}")

lines.extend([
    "",
    f"Total pattern matches: {sum(counts.values())}",
    f"Verified false positives: {len(verified_exceptions)}",
    "",
    "========== VERIFIED EXCEPTIONS =========="
])

lines.extend(verified_exceptions)

lines.extend([
    "",
    "========== BINARY FILES =========="
])

lines.extend(binary_files)

lines.extend([
    "",
    "========== ADMINISTRATIVE EXCLUSIONS =========="
])

lines.extend(administrative_exclusions)

if decode_errors:
    lines.extend(["", "DECODING ERRORS:"] + decode_errors)

if raw_audits:
    lines.extend(["", "RAW AUDIT FILES:"] + raw_audits)

if matches:
    lines.extend(["", "MATCHED LOCATIONS:"] + matches)

lines.extend([
    "",
    "Source files modified: NO",
    "Manual review: REQUIRED",
    "PRIVACY VERIFICATION: "
    + ("PASSED" if passed else "REVIEW REQUIRED")
])

output = "\n".join(lines) + "\n"

report.write_text(output, encoding="utf-8")

print(output)

raise SystemExit(0 if passed else 1)

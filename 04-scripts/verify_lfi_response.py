import hashlib
import json
import sys
from pathlib import Path

markers = {
    "text": b"WAF_LFI_LAB_TEXT_20261129",
    "php": b"WAF_LFI_LAB_PHP_20261129",
}

for name in sys.argv[1:]:
    path = Path(name)
    body = path.read_bytes()
    lower = body.lower()

    result = {
        "file": path.name,
        "body_size": len(body),
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "text_marker_found": markers["text"] in body,
        "php_marker_found": markers["php"] in body,
        "normal_module": b"Vulnerability: File Inclusion" in body,
        "php_warning": b"warning:" in lower,
        "php_fatal_error": b"fatal error" in lower,
    }

    print(json.dumps(result, ensure_ascii=False))

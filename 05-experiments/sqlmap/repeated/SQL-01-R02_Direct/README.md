# SQL-01-R02_Direct

- **Зорилго:** UNION-based SQL Injection эмзэг байдлыг WAF-гүй (`Direct`, `192.168.1.10:4280`) нөхцөлд давтан (`R02`) баталгаажуулах.
- **Орчин ба тохиргоо:** DVWA `Low`, `level=1`, `risk=1`, `--technique=U`, `--flush-session`, `--batch`.
- **Үр дүн:** `id` параметр 2 баганатай UNION SQLi-д эмзэг болох нь `Run 1` (`SQL-01`)-тэй ижил батлагдсан.

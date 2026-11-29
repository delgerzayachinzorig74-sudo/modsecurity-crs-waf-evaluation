# SQL-02-R02_Blind_Direct

- **Зорилго:** Boolean-based Blind SQL Injection эмзэг байдлыг WAF-гүй (`Direct`, `192.168.1.10:4280`) нөхцөлд давтан (`R02`) баталгаажуулах.
- **Орчин ба тохиргоо:** DVWA `Low`, `level=1`, `risk=1`, `--technique=B`, `--flush-session`, `--batch`.
- **Үр дүн:** `id` параметр AND boolean-based blind SQLi-д эмзэг болох нь `Run 1` (`SQL-02`)-тэй ижил батлагдсан.

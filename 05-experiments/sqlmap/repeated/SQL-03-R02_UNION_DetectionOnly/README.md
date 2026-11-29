# SQL-03-R02_UNION_DetectionOnly

- **Зорилго:** UNION-based SQL Injection туршилтыг WAF `DetectionOnly` (`192.168.1.14`, `PL1`, `5/4`) горимд давтан (`R02`) гүйцэтгэх.
- **Орчин ба тохиргоо:** DVWA `Low`, `level=1`, `risk=1`, `--technique=U`, `--flush-session`, `--batch`.
- **Үр дүн:** Халдлага хаагдаагүй бөгөөд `id` параметр 2 баганатай UNION SQLi-д эмзэг болох нь батлагдсан.

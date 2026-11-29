# SQL-04-R02_Blind_DetectionOnly

- **Зорилго:** Boolean-based Blind SQL Injection туршилтыг WAF `DetectionOnly` (`192.168.1.14`, `PL1`, `5/4`) горимд давтан (`R02`) гүйцэтгэх.
- **Орчин ба тохиргоо:** DVWA `Low`, `level=1`, `risk=1`, `--technique=B`, `--flush-session`, `--batch`.
- **Үр дүн:** Халдлага хаагдаагүй бөгөөд `id` параметр AND boolean-based blind SQLi-д эмзэг болох нь батлагдсан.

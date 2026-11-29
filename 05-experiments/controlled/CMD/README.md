# Command Injection (CMD) хяналттай туршилтын бүртгэл

- **Зорилтот төгсгөлийн цэг:** DVWA `/vulnerabilities/exec/` (`Direct`: `192.168.1.10:4280`, `WAF`: `192.168.1.14`)
- **Бодлогын тохиргоо:** ModSecurity CRS PL1 (`932230`, `932235`, `932250`, `932260`), `inbound=5`, `outbound=4`, PL2 оруулаагүй
- **Хувилбарууд:** `CMD-01`–`CMD-08` (8 халдлагын хувилбар, үүнд `CMD-08` URL кодчилолтой) + `BEN-CMD-01`–`BEN-CMD-02` (2 хэвийн оролт)
- **Давталт ба параметр:** Горим бүрд 10 давталт x 10 кейс x 3 горим (`Direct`, `DetectionOnly`, `On`) = нийт 300 хүсэлт (`workers=5`, `timeout=30.0s`)

## Үүссэн файлууд
- `evidence/cmd_server_proof.json` — серверийн ба орчны нотолгоо
- `tables/mode_summary.csv`, `tables/case_summary.csv` — горим ба кейсийн нэгдсэн хүснэгтүүд
- `metrics/three_metrics.csv`, `metrics/three_metrics.json` — үнэлгээний гурван үзүүлэлт
- `validation/validation_proof.json` — баталгаажуулалтын нотолгоо

# Local File Inclusion (LFI) хяналттай туршилтын бүртгэл

- **Зорилтот төгсгөлийн цэг:** DVWA `/vulnerabilities/fi/` (`GET ?page=...`, Security Level: `Low`)
- **Орчин ба тохиргоо:** `Direct` (`192.168.1.10:4280`), `WAF` (`192.168.1.14`), `ModSecurity 3.0.17`, `OWASP CRS 4.30.0`, `PL1`, дүрмийн бүлэг `930`, оролтын аномалийн босго `5`, гаралтын аномалийн босго `4`
- **Халдлагын өгөгдөл:** `LFI-01`–`LFI-07` (7 техникийн хувилбар: relative path, absolute path, traversal depth, path notation, URL encoding, PHP stream wrapper, file type variation)
- **Хэвийн өгөгдөл:** `BEN-LFI-01`–`BEN-LFI-03` (3 хэвийн оролт; нэмэлт 30 хэвийн хэмжилтийг үндсэн 300 хүсэлтэд оруулаагүй)
- **Давталт ба зэрэгцээ гүйцэтгэл:** 10 давталт × 10 хүсэлт × 3 нөхцөл (`Direct`, `DetectionOnly`, `On`) = 300 хүсэлт (`workers=5`)

## Гол үр дүн
- `Direct` (100 хүсэлт): `100/100` `HTTP 200`, халдлагын хориглолт `0.0%`, хэвийн дамжилт `100.0%`, `FPR = 0.0%`, дундаж хугацаа `35.06 ms`.
- `DetectionOnly` (100 хүсэлт): `100/100` `HTTP 200`, халдлагын хориглолт `0.0%`, хэвийн дамжилт `100.0%`, `FPR = 0.0%`, дундаж хугацаа `221.69 ms` (`+186.63 ms`).
- `On` (100 хүсэлт): халдлагын `70/70` (`100.0%`) хүсэлт WAF-аар `HTTP 403` статусаар хориглогдож, хэвийн `30/30` (`100.0%`) хүсэлт `HTTP 200` статусаар дамжин `FPR = 0.0%`, тээвэрлэлтийн алдаа `0`, дундаж хугацаа `118.54 ms` (`+83.48 ms`).

## Багцын бүтэц ба нотолгоо
- `dataset/attacks.csv`, `dataset/benign.csv`
- `direct_10runs_w5/`, `waf_detectiononly_10runs_w5/`, `waf_on_10runs_w5/`
- `evidence/lfi_server_proof.json`, `evidence/lab-files.txt`, `evidence/original-scripts.sha256`
- `tables/mode_summary.csv`, `tables/case_summary.csv`
- `metrics/three_metrics.csv`, `metrics/three_metrics.json`
- `validation/validation_proof.json`
- `SHA256SUMS`


## Серверийн бүртгэлийн баталгаажуулалт

WAF-аар дамжсан 200 HTTP хүсэлтийг NGINX-ийн
хандалтын бүртгэл болон ModSecurity-ийн аудитын
гүйлгээний тоотой тулган баталгаажуулсан.

- [Серверийн нотолгоо](logs/README.md)
- [Аудитын гүйлгээ](logs/audit-transactions.csv)
- [NGINX хандалтын бүртгэл](logs/nginx-access-summary.csv)
- [Дүрмийн давтамж](tables/rule_frequency.csv)
- [Туршилтын metadata](verification/experiment-metadata.json)
- [Файлын бүрэн бүтэн байдлын хэш](SHA256SUMS)

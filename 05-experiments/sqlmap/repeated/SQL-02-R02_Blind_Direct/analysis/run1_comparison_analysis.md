# Анхны (Run 1) туршилттай харьцуулах шинжилгээ — SQL-02-R02

- **Туршилтын ID / Хавтас:** `SQL-02-R02` (`SQL-02-R02_Blind_Direct`)
- **Халдлагын төрөл:** Boolean-based Blind SQL Injection
- **WAF горим:** `Direct` (`PL1`, inbound=5, outbound=4)
- **Гүйцэтгэсэн цагийн интервал (+08:00):** `11:40:00` – `11:42:30`
- **Татагдсан лог:** `nginx_access.log` (0 мөр), `nginx_error.log` (15 мөр), `modsec_audit.log` (0 transaction блок)

## 1. Run 1-ийн үр дүн
- Direct горимд (192.168.1.10:4280) GET id параметр AND boolean-based blind SQLi-д эмзэг, 40 HTTP хүсэлт, 6 удаа 404 Not Found.

## 2. Энэ давталтын (SQL-02-R02) үр дүн
- Direct горимд (192.168.1.10:4280) GET id параметр AND boolean-based blind SQLi-д эмзэг, 40 HTTP хүсэлт, 6 удаа 404 Not Found.

## 3. Анхны (Run 1) туршилтаас юу өөр байна, юу өөрчлөгдөөгүй байна вэ?
- Boolean-based blind эмзэг байдал, хүсэлтийн тоо (40) болон 404 хариуны тоо (6) Run 1-тэй ижил. Зөвхөн цагийн тэмдэгт болон харьцуулах санамсаргүй тоон утгууд өөр гарсан.

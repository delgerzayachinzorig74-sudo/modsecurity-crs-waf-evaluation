# Анхны (Run 1) туршилттай харьцуулах шинжилгээ — SQL-04-R03

- **Туршилтын ID / Хавтас:** `SQL-04-R03` (`SQL-04-R03_Blind_DetectionOnly`)
- **Халдлагын төрөл:** Boolean-based Blind SQL Injection
- **WAF горим:** `DetectionOnly` (`PL1`, inbound=5, outbound=4)
- **Гүйцэтгэсэн цагийн интервал (+08:00):** `11:51:13` – `11:51:17`
- **Татагдсан лог:** `nginx_access.log` (38 мөр), `nginx_error.log` (0 мөр), `modsec_audit.log` (38 transaction блок)

## 1. Run 1-ийн үр дүн
- WAF DetectionOnly (192.168.1.14, PL1, 5/4) горимд халдлага хаагдаагүй, GET id параметр AND boolean-based blind SQLi-д эмзэг, 40 HTTP хүсэлт, 6 удаа 404.

## 2. Энэ давталтын (SQL-04-R03) үр дүн
- WAF DetectionOnly (192.168.1.14, PL1, 5/4) горимд халдлага хаагдаагүй, GET id параметр AND boolean-based blind SQLi-д эмзэг, 40 HTTP хүсэлт, 6 удаа 404.

## 3. Анхны (Run 1) туршилтаас юу өөр байна, юу өөрчлөгдөөгүй байна вэ?
- Run 1-тэй адил DetectionOnly горимд халдлага хаагдаагүй, 40 хүсэлтээр (6x 404) boolean-based blind SQLi батлагдсан. Зөвхөн гүйцэтгэлийн цагийн тэмдэгт болон тоон утга өөр байна.

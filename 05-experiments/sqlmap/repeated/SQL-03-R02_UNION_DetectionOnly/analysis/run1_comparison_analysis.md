# Анхны (Run 1) туршилттай харьцуулах шинжилгээ — SQL-03-R02

- **Туршилтын ID / Хавтас:** `SQL-03-R02` (`SQL-03-R02_UNION_DetectionOnly`)
- **Халдлагын төрөл:** UNION-based SQL Injection
- **WAF горим:** `DetectionOnly` (`PL1`, inbound=5, outbound=4)
- **Гүйцэтгэсэн цагийн интервал (+08:00):** `11:43:00` – `11:43:53`
- **Татагдсан лог:** `nginx_access.log` (35 мөр), `nginx_error.log` (0 мөр), `modsec_audit.log` (35 transaction блок)

## 1. Run 1-ийн үр дүн
- WAF DetectionOnly (192.168.1.14, PL1, 5/4) горимд халдлага хаагдаагүй, GET id параметр 2 баганатай UNION SQLi-д эмзэг, 25 HTTP хүсэлт.

## 2. Энэ давталтын (SQL-03-R02) үр дүн
- WAF DetectionOnly (192.168.1.14, PL1, 5/4) горимд халдлага хаагдаагүй, GET id параметр 2 баганатай UNION SQLi-д эмзэг, 25 HTTP хүсэлт.

## 3. Анхны (Run 1) туршилтаас юу өөр байна, юу өөрчлөгдөөгүй байна вэ?
- Run 1-тэй адил WAF зөвхөн бүртгэл хийж (DetectionOnly), халдлагыг хаагаагүй тул UNION SQLi эмзэг байдал хэвээр батлагдсан. Зөвхөн цагийн интервал, лог дахь timestamp болон audit transaction ID өөр байна.

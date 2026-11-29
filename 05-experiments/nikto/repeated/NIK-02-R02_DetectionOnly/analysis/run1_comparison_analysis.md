# Анхны (Run 1) туршилттай харьцуулах шинжилгээ — NIK-02-R02

- **Туршилтын ID / Хавтас:** `NIK-02-R02` (`NIK-02-R02_DetectionOnly`)
- **Хэрэгсэл & Plugin:** Nikto v2.6.0 (`headers;httpoptions`)
- **Зорилт / WAF горим:** `http://192.168.1.14/ (dvwa.test)` | горим: `DetectionOnly` (`PL1`, 5/4)
- **Гүйцэтгэсэн цагийн интервал (+08:00):** `12:38:29` – `12:38:32`
- **Татагдсан лог:** `nginx_access.log` (23 мөр), `nginx_error.log` (0 мөр), `modsec_audit.log` (24 transaction блок)

## 1. Run 1-ийн үр дүн
- Run 1 (NIK-02_DetectionOnly) дээр WAF DetectionOnly горимд Nikto (`headers;httpoptions`) 42 хүсэлт илгээж, 6 мэдээлэл тайлагнасан, хаалт хийгдээгүй.

## 2. Энэ давталтын (NIK-02-R02) үр дүн
- Run 1 (NIK-02_DetectionOnly) дээр WAF DetectionOnly горимд Nikto (`headers;httpoptions`) 42 хүсэлт илгээж, 6 мэдээлэл тайлагнасан, хаалт хийгдээгүй.

## 3. Анхны (Run 1) туршилтаас юу өөр байна, юу өөрчлөгдөөгүй байна вэ?
- Хүсэлтийн тоо (42), 6 мэдээлэл болон хаалт хийгдээгүй төлөв Run 1-тэй ижил. Зөвхөн цагийн тэмдэгт (`12:38:29–12:38:32`) ба audit transaction ID өөр байна.

## 4. HTTP 403 эх сурвалжийн ялгаа
- DetectionOnly горимд aud_403=0 бөгөөд access логт гарсан 403 нь WAF-ийн хаалт биш Apache/backend талаас ирсэн хариу байна (Run 1-тэй ижил).

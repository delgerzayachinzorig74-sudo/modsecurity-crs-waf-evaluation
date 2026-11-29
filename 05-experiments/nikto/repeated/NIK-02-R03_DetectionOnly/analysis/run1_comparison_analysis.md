# Анхны (Run 1) туршилттай харьцуулах шинжилгээ — NIK-02-R03

- **Туршилтын ID / Хавтас:** `NIK-02-R03` (`NIK-02-R03_DetectionOnly`)
- **Хэрэгсэл & Plugin:** Nikto v2.6.0 (`headers;httpoptions`)
- **Зорилт / WAF горим:** `http://192.168.1.14/ (dvwa.test)` | горим: `DetectionOnly` (`PL1`, 5/4)
- **Гүйцэтгэсэн цагийн интервал (+08:00):** `12:40:41` – `12:40:43`
- **Татагдсан лог:** `nginx_access.log` (14 мөр), `nginx_error.log` (0 мөр), `modsec_audit.log` (15 transaction блок)

## 1. Run 1-ийн үр дүн
- Run 1 (NIK-02_DetectionOnly) дээр WAF DetectionOnly горимд Nikto (`headers;httpoptions`) 42 хүсэлт илгээж, 6 мэдээлэл тайлагнасан.

## 2. Энэ давталтын (NIK-02-R03) үр дүн
- Run 1 (NIK-02_DetectionOnly) дээр WAF DetectionOnly горимд Nikto (`headers;httpoptions`) 42 хүсэлт илгээж, 6 мэдээлэл тайлагнасан.

## 3. Анхны (Run 1) туршилтаас юу өөр байна, юу өөрчлөгдөөгүй байна вэ?
- Run 1 болон R02-той үр дүн (42 хүсэлт, 6 мэдээлэл) яг ижил. Зөвхөн гүйцэтгэлийн цаг (`12:40:41–12:40:43`) ба audit ID өөр байна.

## 4. HTTP 403 эх сурвалжийн ялгаа
- DetectionOnly горимд aud_403=0 бөгөөд access логт гарсан 403 нь WAF-ийн хаалт биш Apache/backend талаас ирсэн хариу байна (Run 1 болон R02-той ижил).

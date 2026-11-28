# Nikto туршилтын нэгдсэн шинжилгээ

## 1. Шинжилгээний зорилго

Nikto 2.6.0 хэрэгслээр гүйцэтгэсэн туршилтын
үр дүнг нэгтгэж, ModSecurity v3 болон OWASP CRS-ийн
дүрмийн шалгалт, аномалийн оноо, хориглох шийдвэр
болон HTTP хариу кодын ялгааг шинжилсэн.

## 2. Туршилтын эх өгөгдөл

| Туршилт | Нөхцөл | Шинжилгээнд оруулсан |
|---|---|---|
| NIK-01_Direct_Pilot | Урьдчилсан туршилт | Үгүй |
| NIK-01_Direct | Direct | Тийм |
| NIK-02_DetectionOnly | DetectionOnly | Тийм |
| NIK-03_On | On | Тийм |

Эх өгөгдөл: ../../05-experiments/nikto/

Дөрвөн туршилтын нийт 154 файлаас SHA-256
жагсаалтад бүртгэгдсэн 150 файлыг баталгаажуулсан.

Урьдчилсан туршилтыг үндсэн гурван туршилтын
харьцуулалтад оруулаагүй.

## 3. WAF-ийн тохиргоо

- NGINX: 1.31.6
- ModSecurity: 3.0.17
- OWASP CRS: 4.30.0
- Blocking paranoia level: 1
- Detection paranoia level: 1
- Inbound anomaly score threshold: 5
- Outbound anomaly score threshold: 4

DetectionOnly болон On туршилтын хооронд
ModSecurity-ийн ажиллагааны горимыг өөрчилсөн.

## 4. Хавтасны бүтэц

- data/: Нэгдсэн есөн CSV файл.
- scripts/: Өгөгдөл, хүснэгт, график боловсруулах скрипт.
- tables/: Харьцуулсан есөн хүснэгт.
- charts/: Таван графикийн PNG болон PDF файл.
- verification/: Баталгаажуулалтын мэдээлэл.
- results.md: Нэгдсэн үр дүнгийн дэлгэрэнгүй тайлбар.
- limitations.md: Туршилт, шинжилгээний хязгаарлалт.

## 5. Нэгдсэн өгөгдөл

| Файл | Өгөгдлийн мөр |
|---|---:|
| experiment-comparison.csv | 3 |
| http-status-comparison.csv | 15 |
| crs-rule-comparison.csv | 4 |
| anomaly-score-distribution.csv | 4 |
| anomaly-score-summary.csv | 14 |
| nikto-findings-comparison.csv | 6 |
| transactions.csv | 84 |
| blocking-actions.csv | 4 |
| http-protocol-comparison.csv | 4 |

Direct туршилтын WAF-д хамаарахгүй утгыг
CSV өгөгдөлд хоосон, харьцуулсан хүснэгтэд
N/A гэж тэмдэглэсэн.

Аудитын бүртгэлгүй хүсэлтийн аномалийн
оноог 0 гэж тооцоогүй.

## 6. Өгөгдөл боловсруулах дараалал

Репозиторийн үндсэн хавтсаас дараах
командуудыг ажиллуулна.

    python3 06-results/nikto/scripts/consolidate-results.py
    python3 06-results/nikto/scripts/generate-tables.py
    python3 06-results/nikto/scripts/generate-charts.py

Өгөгдөл болон хүснэгт боловсруулахад
Python-ийн стандарт санг ашигласан.

График боловсруулахад Matplotlib
3.10.7+dfsg1 хувилбарыг ашигласан.

Эх туршилтын файлуудыг өөрчлөхгүйгээр
нэгдсэн өгөгдлийг боловсруулна.

## 7. Үндсэн үр дүн

| Үзүүлэлт | Direct | DetectionOnly | On |
|---|---:|---:|---:|
| Nikto хүсэлт | 41 | 42 | 42 |
| ModSecurity аудит | N/A | 36 | 36 |
| Apache хүсэлт | 41 | 36 | 32 |
| Босго утгад хүрсэн | N/A | 4 | 4 |
| WAF хориглосон | N/A | 0 | 4 |
| Apache HTTP 403 | 0 | 1 | 1 |
| Nikto-ийн мэдээлэл | 6 | 6 | 6 |

On горимд дөрвөн хүсэлтийг WAF хориглосон
болохыг аудитын болон алдааны бүртгэлээр
баталгаажуулсан.

Apache-ийн хандалтын хязгаарлалтаас
үүссэн HTTP 403 хариуг WAF-ийн хориглох
үйлдлээс тусад нь ангилсан.

Дэлгэрэнгүй үр дүнг results.md файлд тусгасан.

## 8. Графикууд

- figure-01-http-request-processing
- figure-02-http-status-distribution
- figure-03-anomaly-score-distribution
- figure-04-threshold-and-blocking
- figure-05-http-403-origins

График бүрийг PNG болон PDF хэлбэрээр
хадгалсан. PNG файлыг 300 DPI тохиргоогоор
үүсгэсэн.

## 9. Өгөгдлийн хамгаалалт

ModSecurity-ийн аудитын эх бүртгэл дэх
Cookie болон Set-Cookie толгой мэдээллийн
утгыг халхалсан хувилбарыг шинжилгээнд ашигласан.

Халхлаагүй эх бүртгэлийг репозиторид
оруулаагүй бөгөөд хувийн архивт хадгалсан.

## 10. Үр дүнгийн хэрэглээ

Nikto-ийн туршилтын үр дүнг WAF-ийн
дүрмийн шалгалт болон хориглох шийдвэрийн
ажиллагааг тайлбарлахад ашиглана.

Дипломын үндсэн гурван үнэлгээний үзүүлэлтийг
тусгайлан бэлтгэсэн оролтын өгөгдөл бүхий
хяналттай туршилтаар тооцно.

Туршилтын хязгаарлалтыг limitations.md
файлд дэлгэрэнгүй тусгасан.

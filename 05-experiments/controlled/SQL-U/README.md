# SQL-U — UNION-based SQL Injection

## Туршилтын зорилго

ModSecurity v3 болон OWASP CRS 4.30.0-ийн
UNION-based SQL Injection халдлагын эсрэг
хамгаалалтын үр нөлөөг үнэлэх.

## Туршилтын нөхцөл

- Application: DVWA
- Security level: Low
- ModSecurity: 3.0.17
- OWASP CRS: 4.30.0
- Paranoia level: PL1
- Inbound threshold: 5
- Outbound threshold: 4
- Parallel workers: 5
- Attack cases: 10
- Benign cases: 5
- Repetitions: 10
- Modes: Direct, DetectionOnly, On
- Total requests: 450

## Туршилтын үр дүн

| Mode | Attack | Benign | HTTP 200 | HTTP 403 |
|---|---:|---:|---:|---:|
| Direct | 100 | 50 | 150 | 0 |
| DetectionOnly | 100 | 50 | 150 | 0 |
| On | 100 | 50 | 50 | 100 |

## Үнэлгээний үзүүлэлт

- Attack blocking efficiency: 100%
- Request processing latency overhead: 111.08 ms
  (On, benign requests)
- False positive rate based on blocking: 0%

## Аномалийн онооны шинжилгээ

DetectionOnly болон On горим тус бүрд:

- Attack: 18 оноотой 60 хүсэлт
- Attack: 28 оноотой 40 хүсэлт
- Benign: 3 оноотой 50 хүсэлт

SQL Injection илрүүлэх 942100, 942190, 942360
дүрмийн нөхцөл халдлагын бүх хүсэлтэд биелсэн.

942140, 942151 дүрмийн нөхцөл халдлагын
40 хүсэлтэд нэмэлтээр биелсэн.

949110 дүрэм оролтын аномалийн оноог
босго утгатай харьцуулсан.

## Баталгаажуулалт

- Client requests: 450
- WAF requests: 300
- NGINX log matches: 300/300
- ModSecurity audit matches: 300/300
- Complete audit transactions: 300/300
- HTTP status matches: 300/300
- Missing records: 0
- Duplicate records: 0

## Судалгааны хязгаарлалт

WAF-д тоон IP хаягаар хандсан тул 920350 дүрмийн
нөхцөл бүх хүсэлтэд биелж, 3 оноо нэмэгдсэн.

Хэвийн хүсэлтэд SQL Injection илрүүлэх дүрмийн
нөхцөл биелээгүй бөгөөд хориглох шийдвэр гараагүй.

Хугацааны хэмжилт нь клиент талаас хэмжсэн нийт
хугацаа бөгөөд WAF-ийн дотоод боловсруулалтын
хугацааг дангаар илэрхийлэхгүй.

Үр дүн нь сонгосон оролтууд болон PL1, 5/4
тохиргооны хүрээнд хүчинтэй.

## Өгөгдлийн хадгалалт

Эх аудитын бүртгэл болон нууц мэдээлэл агуулж
болзошгүй файлуудыг хувийн архивт хадгалсан.
Боловсруулсан үр дүнг CSV хэлбэрээр хадгалсан.

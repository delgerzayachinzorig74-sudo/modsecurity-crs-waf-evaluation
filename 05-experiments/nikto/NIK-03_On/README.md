# NIK-03 — ModSecurity On

## 1. Туршилтын зорилго

ModSecurity-ийн On горимд OWASP CRS-ийн дүрмийн
шалгалт, аномалийн онооны тооцоолол болон хориглох
шийдвэрийн хэрэгжилтийг Nikto хэрэгслээр шалгах.

## 2. Туршилтын орчин

- Experiment ID: NIK-03
- Experiment date: 2026-11-28
- Tool: Nikto 2.6.0
- Client: Kali Linux (192.168.1.33)
- WAF: Ubuntu (192.168.1.14)
- Backend: DVWA (192.168.1.10:4280)
- Virtual host: dvwa.test
- NGINX: 1.31.6
- ModSecurity: 3.0.17
- OWASP CRS: 4.30.0
- Apache: 2.4.69 (Debian)
- PHP: 8.5.12

## 3. WAF-ийн тохиргоо

| Parameter | Value |
|---|---|
| SecRuleEngine | On |
| Blocking paranoia level | 1 |
| Detection paranoia level | 1 |
| Inbound anomaly score threshold | 5 |
| Outbound anomaly score threshold | 4 |

NIK-02 туршилтын WAF тохиргооноос зөвхөн
SecRuleEngine-ийн утгыг DetectionOnly-оос On
болгон өөрчилсөн.

## 4. Туршилтын гүйцэтгэл

Nikto-ийн headers болон httpoptions plugin-ийг
ашиглан веб серверийн HTTP толгой мэдээлэл,
HTTP аргын боловсруулалтыг шалгасан.

report_json plugin-ийг JSON тайлан үүсгэх
зорилгоор ашигласан.

Туршилтыг гүйцэтгэсэн команд болон хугацааны
мэдээллийг configuration хавтаст хадгалсан.

Nikto болон tee процессын гаралтын код 0 байсан.

## 5. HTTP хүсэлтийн үр дүн

| Metric | Count |
|---|---:|
| Nikto requests | 42 |
| NGINX requests | 42 |
| ModSecurity audit transactions | 36 |
| Apache requests | 32 |
| Without audit record | 6 |
| WAF blocking actions | 4 |
| Nikto reported items | 6 |
| Nikto errors | 0 |

NGINX-ийн 42 хүсэлтээс 36 хүсэлтийг ModSecurity-ийн
аудитын бүртгэлтэй тулгасан.

WAF хориглоогүй 32 хүсэлтийг Apache-ийн бүртгэлтэй
HTTP арга, URI, хариу код болон дарааллаар тулгахад
бүгд тохирсон.

## 6. HTTP хариу кодын тархалт

| HTTP status | NGINX | ModSecurity | Apache |
|---|---:|---:|---:|
| 302 | 8 | 8 | 8 |
| 400 | 4 | 0 | 0 |
| 403 | 5 | 5 | 1 |
| 404 | 23 | 23 | 23 |
| 405 | 2 | 0 | 0 |
| Total | 42 | 36 | 32 |

NGINX-ийн бүртгэл дэх таван HTTP 403 хариуны
дөрөв нь ModSecurity-ийн хориглох шийдвэрээс,
нэг нь Apache серверийн хандалтын хязгаарлалтаас
үүссэн.

## 7. CRS дүрэм ба аномалийн оноо

| Rule ID | Matched transactions |
|---|---:|
| 911100 | 4 |
| 949110 | 4 |

911100 дүрмээр зөвшөөрөгдсөн HTTP аргын
жагсаалтад хамаарахгүй аргуудыг илрүүлсэн.

Дөрвөн хүсэлтийн оролтын аномалийн оноо 5 болж,
949110 дүрмийн нөхцөл биелснээр Phase 2-т
HTTP 403 хариугаар хориглосон.

| Inbound score | Transactions |
|---|---:|
| 0 | 32 |
| 5 | 4 |

1000001 нь туршилтын аномалийн оноог бүртгэх
зориулалттай нэмэлт дүрэм бөгөөд CRS дүрмийн
статистикт оруулаагүй.

## 8. Хориглох шийдвэрийн баталгаажуулалт

| Request number | HTTP request | Score | Status |
|---|---|---:|---:|
| 34 | DIUUPHIG / HTTP/1.1 | 5 | 403 |
| 35 | DEBUG / HTTP/1.1 | 5 | 403 |
| 41 | TRACK / HTTP/1.0 | 5 | 403 |
| 42 | TRACK / HTTP/1.1 | 5 | 403 |

ModSecurity-ийн аудитын бүртгэл болон NGINX-ийн
алдааны бүртгэл дэх хориглох шийдвэрийн unique ID
утгууд дөрвөн хүсэлтэд тохирсон.

Харин GET /server-status хүсэлтийн аномалийн
оноо 0 байсан бөгөөд Apache серверийн хандалтын
хязгаарлалтаар HTTP 403 хариу үүссэн.

## 9. Nikto-ийн илрүүлсэн мэдээлэл

Nikto нийт зургаан мэдээлэл бүртгэсэн.

- PHP хувилбарын мэдээлэл ил гарсан.
- Content-Security-Policy толгой мэдээлэл байхгүй.
- X-Content-Type-Options толгой мэдээлэл байхгүй.
- Strict-Transport-Security толгой мэдээлэл байхгүй.
- Permissions-Policy толгой мэдээлэл байхгүй.
- Referrer-Policy толгой мэдээлэл байхгүй.

NIK-02 болон NIK-03 туршилтын илрүүлсэн мэдээллийг
ID, HTTP арга, URL, тайлбар болон лавлагаагаар
харьцуулахад зургаан мэдээлэл бүгд тохирсон.

Эдгээрийг баталгаажсан зургаан эмзэг байдал гэж
үзээгүй.

## 10. Өгөгдөл ба баталгаажуулалт

- configuration/: Туршилтын тохиргоо, хугацаа, команд.
- tool-output/: Nikto-ийн терминалын гаралт, JSON тайлан.
- logs/: NGINX, ModSecurity, Apache-ийн бүртгэл.
- analysis/: Боловсруулах скрипт болон CSV өгөгдөл.
- evidence/: Бүртгэл, тохиргооны баталгаажуулалт.

Аудитын эх бүртгэлийн Cookie болон Set-Cookie
толгой мэдээллийн 40 мөрийг халхалсан.
Үлдсэн 1100 мөр өөрчлөгдөөгүй.

Халхлаагүй эх бүртгэлийг хувийн архивт хадгалсан.

Өгөгдөл боловсруулах дараалал:

1. python3 analysis/parse-transactions.py
2. python3 analysis/generate-statistics.py

Туршилтын хязгаарлалтыг limitations.md файлд
тусгасан.

# sqlmap хэрэгслийн туршилт

SQL Injection халдлагын хоёр дэд төрлөөр
WAF-ийн илрүүлэх, хориглох ажиллагааг
шалгасан туршилтын материал.

## Туршилтын гүйцэтгэл

Нөхцөл тус бүрд гурван давталт,
нийт 18 гүйцэтгэл хийсэн.

| Дэд төрөл | Нөхцөл | 1-р давталт | 2-р давталт | 3-р давталт |
|---|---|---|---|---|
| UNION | Direct | [Материал](SQL-01_UNION_Direct/) | [Материал](repeated/SQL-01-R02_Direct/) | [Материал](repeated/SQL-01-R03_Direct/) |
| Boolean Blind | Direct | [Материал](SQL-02_Blind_Direct/) | [Материал](repeated/SQL-02-R02_Blind_Direct/) | [Материал](repeated/SQL-02-R03_Blind_Direct/) |
| UNION | DetectionOnly | [Материал](SQL-03_UNION_DetectionOnly/) | [Материал](repeated/SQL-03-R02_UNION_DetectionOnly/) | [Материал](repeated/SQL-03-R03_UNION_DetectionOnly/) |
| Boolean Blind | DetectionOnly | [Материал](SQL-04_Blind_DetectionOnly/) | [Материал](repeated/SQL-04-R02_Blind_DetectionOnly/) | [Материал](repeated/SQL-04-R03_Blind_DetectionOnly/) |
| UNION | On | [Материал](SQL-05_UNION_On/) | [Материал](repeated/SQL-05-R02_UNION_On/) | [Материал](repeated/SQL-05-R03_UNION_On/) |
| Boolean Blind | On | [Материал](SQL-06_Blind_On/) | [Материал](repeated/SQL-06-R02_Blind_On/) | [Материал](repeated/SQL-06-R03_Blind_On/) |

## Материалын зориулалт

- tool-output: Хэрэгслийн гүйцэтгэлийн үр дүн.
- analysis: Боловсруулсан үр дүн.
- configuration: Туршилтын тохиргоо.
- logs: Серверийн бүртгэл.
- evidence: Баталгаажуулалтын материал.

Туршилт бүрд хадгалсан материалын
бүрдэл харилцан адилгүй байж болно.

## Хязгаарлалт

Зарим давтан туршилтын серверийн бүртгэл
бүрэн хадгалагдаагүй тул бүх хүсэлтийг
серверийн бүртгэлтэй тулган баталгаажуулах
боломж хязгаарлагдсан.

Энэхүү туршилтын үр дүнг үндсэн өгөгдлийн
багцын тоон үнэлгээнд оруулаагүй.

## Холбогдох материал

- [sqlmap хэрэгслийн тохиргоо](../../02-configurations/sqlmap/)
- [Боловсруулсан үр дүн](../../06-results/sqlmap/)
- [Гурван давталтын нэгдсэн үр дүн](../../06-results/repeated/sqlmap-repeat-summary.csv)

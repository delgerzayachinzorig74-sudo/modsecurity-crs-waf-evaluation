# Үндсэн өгөгдлийн багц

Судалгаанд ашигласан халдлагын 49, хэвийн
25 оролт бүхий үндсэн өгөгдлийн багц.

## Өгөгдлийн бүтэц

| Халдлагын дэд төрөл | Халдлагын оролт | Хэвийн оролт |
|---|---:|---:|
| UNION-based SQL Injection | 10 | 5 |
| Boolean-based Blind SQL Injection | 10 | 5 |
| Reflected XSS | 7 | 5 |
| Stored XSS | 7 | 5 |
| OS Command Injection | 8 | 2 |
| Local File Inclusion | 7 | 3 |
| **Нийт** | **49** | **25** |

## Өгөгдлийн файлууд

| Халдлагын дэд төрөл | Халдлагын оролт | Хэвийн оролт |
|---|---|---|
| SQL UNION | [CSV](attacks/sql_union.csv) | [CSV](benign/sql_union.csv) |
| SQL Blind | [CSV](attacks/sql_blind.csv) | [CSV](benign/sql_blind.csv) |
| XSS Reflected | [CSV](attacks/xss_reflected.csv) | [CSV](benign/xss_reflected.csv) |
| XSS Stored | [CSV](attacks/xss_stored.csv) | [CSV](benign/xss_stored.csv) |
| OS Command Injection | [CSV](attacks/command_injection.csv) | [CSV](benign/command_injection.csv) |
| LFI | [CSV](attacks/lfi.csv) | [CSV](benign/lfi.csv) |

## Туршилтад ашигласан байдал

Үндсэн туршилтыг Direct, DetectionOnly,
On нөхцөлд тус бүр 10 давталтаар гүйцэтгэсэн.

74 × 10 × 3 = 2220 HTTP хүсэлт.

Эцсийн баталгаажуулалтыг T05 тохиргоонд
10 давталтаар гүйцэтгэсэн.

74 × 10 = 740 HTTP хүсэлт.

## Бүрэн бүтэн байдал

- [SHA-256 хэш утгууд](SHA256SUMS)
- [Эцсийн туршилтын үр дүн](../08-final-validation-T05/results/request-results.csv)
- [Өгөгдлийн тулгалтын шалгалт](../08-final-validation-T05/evidence/dataset-record-verification.txt)

SHA256SUMS файлыг нийтлэх үеийн үндсэн
өгөгдлийн багцын бүрэн бүтэн байдлыг
шалгах зориулалтаар үүсгэсэн.

Урьдчилсан нэмэлт 43 оролттой өгөгдлийн
багцыг үндсэн үнэлгээнд ашиглаагүй.

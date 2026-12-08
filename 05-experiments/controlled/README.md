# Үндсэн өгөгдлийн багцад суурилсан туршилт

Халдлагын 49, хэвийн 25 оролтыг ашиглан
WAF-ийн хамгаалалтын үр дүнг үнэлсэн
туршилтын материал.

## Туршилтын бүтэц

| Үзүүлэлт | Утга |
|---|---|
| Халдлагын дэд төрөл | 6 |
| Халдлагын оролт | 49 |
| Хэвийн оролт | 25 |
| Туршилтын нөхцөл | Direct, DetectionOnly, On |
| Давталт | 10 |
| Зэрэгцээ гүйцэтгэгч | 5 |
| Төлөвлөсөн нийт хүсэлт | 2220 |

## Туршилтын материал

| Халдлагын дэд төрөл | Хавтас | Нэгтгэсэн үр дүн |
|---|---|---|
| UNION-based SQL Injection | [SQL-U](SQL-U/) | [CSV](SQL-U/sql_u_3modes_summary.csv) |
| Boolean-based Blind SQL Injection | [SQL-B](SQL-B/) | [CSV](SQL-B/analysis/sql_b_3modes_summary.csv) |
| Reflected XSS | [XSS-R](XSS-R/) | [CSV](XSS-R/analysis/xss_r_metrics_summary.csv) |
| Stored XSS | [XSS-S](XSS-S/) | [CSV](XSS-S/analysis/xss_s_metrics_summary.csv) |
| OS Command Injection | [CMD](CMD/) | [CSV](CMD/tables/mode_summary.csv) |
| Local File Inclusion | [LFI](LFI/) | [CSV](LFI/tables/mode_summary.csv) |

## Материалын зориулалт

Туршилтын хавтас бүрд клиент талын үр дүн,
серверийн бүртгэл, дүрмийн тохирол,
аномалийн оноо, боловсруулсан үр дүн,
баталгаажуулалтын материал хадгалсан.

Хавтас бүрийн README файлаас тухайн
туршилтын дэлгэрэнгүй мэдээллийг харна.

## Холбогдох материал

- [Үндсэн өгөгдлийн багц](../../03-datasets/)
- [Программын код](../../04-scripts/)
- [Боловсруулсан үр дүн](../../06-results/)
- [Аномалийн онооны шинжилгээ](../../07-tuning/01-score-analysis/)
- [Эцсийн баталгаажуулалт](../../08-final-validation-T05/)

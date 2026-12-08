# Туршилтын боловсруулсан үр дүн

Дипломын тайланд тусгасан туршилтын
боловсруулсан үр дүн, нэгтгэсэн хүснэгт,
баталгаажуулалтын материалыг агуулна.

## Автомат хэрэгслийн туршилт

| Туршилт | Материал |
|---|---|
| sqlmap-ийн үндсэн үр дүн | [Үзэх](sqlmap/) |
| Nikto-ийн үндсэн үр дүн | [Үзэх](nikto/) |
| Автомат хэрэгслийн давтан туршилт | [Үзэх](repeated/) |
| sqlmap-ийн 18 гүйцэтгэл | [CSV](repeated/sqlmap-repeat-summary.csv) |
| Nikto-ийн 9 гүйцэтгэл | [CSV](repeated/nikto-repeat-summary.csv) |

## Үндсэн өгөгдлийн багцын туршилт

| Халдлагын дэд төрөл | Үр дүн |
|---|---|
| UNION-based SQL Injection | [Үзэх](../05-experiments/controlled/SQL-U/) |
| Boolean-based Blind SQL Injection | [Үзэх](../05-experiments/controlled/SQL-B/) |
| Reflected XSS | [Үзэх](../05-experiments/controlled/XSS-R/) |
| Stored XSS | [Үзэх](../05-experiments/controlled/XSS-S/) |
| OS Command Injection | [Үзэх](../05-experiments/controlled/CMD/) |
| Local File Inclusion | [Үзэх](../05-experiments/controlled/LFI/) |

## Хэмжих үзүүлэлт

| Товчлол | Хэмжих үзүүлэлт |
|---|---|
| ABE | Халдлага хориглох үр ашиг |
| FPR | Буруу эерэг үр дүнгийн хувь |
| RPLO | Хүсэлт боловсруулах хугацааны нэмэгдэл |

## Нэгдсэн үнэлгээ

- [Халдлага хориглох үр ашиг, буруу эерэг үр дүнгийн хувь](../07-tuning/01-score-analysis/actual_blocking_metrics.csv)
- [Дүрмийн тохирлын давтамж](../07-tuning/01-score-analysis/rule_frequency.csv)
- [Аномалийн онооны тархалт](../07-tuning/01-score-analysis/score_distribution.csv)
- [Аномалийн онооны нэгтгэл](../07-tuning/01-score-analysis/score_summary.csv)
- [Босго утгын харьцуулалт](../07-tuning/05-comparative-analysis/threshold-comparison-overall.csv)
- [Хүсэлт боловсруулах хугацааны нэмэгдэл](../07-tuning/latency/repeat-02/analysis/rplo_repeat_comparison.csv)
- [Эцсийн баталгаажуулалтын үр дүн](../08-final-validation-T05/analysis/final-validation-summary.csv)

Автомат хэрэгслийн туршилтын үр дүнг
үндсэн хэмжих үзүүлэлтийн тооцооллоос
тусад нь авч үзсэн.

## Холбогдох материал

- [Туршилтын эх материал](../05-experiments/)
- [Үндсэн өгөгдлийн багц](../03-datasets/)
- [Туршилт гүйцэтгэх программын код](../04-scripts/)
- [Тохиргооны оновчлол](../07-tuning/)
- [Эцсийн баталгаажуулалт](../08-final-validation-T05/)

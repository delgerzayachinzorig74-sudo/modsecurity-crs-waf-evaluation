# Туршилтын тохиргоо

## WAF-ийн тохиргооны файлууд

| Файл | Илрүүлэх горим | Хориглох горим |
|---|---|---|
| modsecurity.conf | [Файл](../05-experiments/nikto/NIK-02_DetectionOnly/configuration/modsecurity.conf) | [Файл](../05-experiments/nikto/NIK-03_On/configuration/modsecurity.conf) |
| main.conf | [Файл](../05-experiments/nikto/NIK-02_DetectionOnly/configuration/main.conf) | [Файл](../05-experiments/nikto/NIK-03_On/configuration/main.conf) |
| crs-setup.conf | [Файл](../05-experiments/nikto/NIK-02_DetectionOnly/configuration/crs-setup.conf) | [Файл](../05-experiments/nikto/NIK-03_On/configuration/crs-setup.conf) |
| waf-phase5-test.conf | [Файл](../05-experiments/nikto/NIK-02_DetectionOnly/configuration/waf-phase5-test.conf) | [Файл](../05-experiments/nikto/NIK-03_On/configuration/waf-phase5-test.conf) |

Эдгээр нь холбогдох туршилтын үеийн
тохиргооны файлууд юм.

## Сонгосон T05 тохиргоо

- ModSecurity: On
- CRS: 4.30.0
- Хамгаалалтын түвшин: PL1
- Оролтын аномалийн онооны босго утга: 5
- Гаралтын аномалийн онооны босго утга: 4

## Туршилтын хэрэгслүүд

- [sqlmap-ийн хувилбар, бүрэлдэхүүн](sqlmap/)
- [Nikto-ийн хувилбар, бүрэлдэхүүн](nikto/)
- [Эцсийн баталгаажуулалт](../08-final-validation-T05/)

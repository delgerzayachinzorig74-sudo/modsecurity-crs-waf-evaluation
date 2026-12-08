# Туршилт гүйцэтгэх программын код

## Үндсэн программын код

| Файл | Зориулалт |
|---|---|
| [common.py](common.py) | Нийтлэг ажиллагаа |
| [run_common_module.py](run_common_module.py) | Туршилтын модулийн гүйцэтгэл |
| [run_lfi_experiment.py](run_lfi_experiment.py) | LFI туршилт |

## Халдлагын дэд төрлөөр ангилсан скрипт

| Халдлагын дэд төрөл | Скрипт |
|---|---|
| SQL UNION | [test_sql_union.py](test_sql_union.py) |
| SQL Blind | [test_sql_blind.py](test_sql_blind.py) |
| XSS Reflected | [test_xss_reflected.py](test_xss_reflected.py) |
| XSS Stored | [test_xss_stored.py](test_xss_stored.py) |
| OS Command Injection | [test_command_injection.py](test_command_injection.py) |
| LFI | [test_lfi.py](test_lfi.py) |

## Үр дүн боловсруулах, баталгаажуулах

- [Үр дүнгийн шинжилгээ](analyze_results.py)
- [Давталтын үр дүн нэгтгэх](merge_repetitions.py)
- [Бүртгэл тулгах](correlate_logs.py)
- [Өгөгдлийн багц шалгах](validate_dataset.py)
- [Зэрэгцээ гүйцэтгэл шалгах](check_parallel.py)
- [LFI хариу шалгах](verify_lfi_response.py)

## Аудитын бүртгэлийн шинжилгээ

- [SQL UNION](analyze_sqlu_audit.py)
- [SQL Blind](analyze_sqlb_audit.py)
- [XSS Reflected](analyze_xssr_audit.py)
- [XSS Stored](analyze_xsss_audit.py)
- [XSS Stored үр дүн](analyze_xss_stored.py)

## Холбогдох материал

- [Үндсэн өгөгдлийн багц](../03-datasets/)
- [Үндсэн туршилтууд](../05-experiments/controlled/)
- [Боловсруулсан үр дүн](../06-results/)
- [Хугацааны хэмжилт](../07-tuning/latency/)

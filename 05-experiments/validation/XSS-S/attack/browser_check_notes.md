# XSS-S Хөтчөөр Баталгаажуулах Тэмдэглэл

- Зорилтот хаяг: `/vulnerabilities/xss_s/` (`POST`, `mtxMessage` талбар)
- Төлөв тусгаарлалт: Шалгалт эхлэхээс өмнө болон шинэ кейс/давталтын өмнө өгөгдлийн сангийн (`guestbook`) өмнөх бичлэгийг цэвэрлэнэ.
- Бүртгэх хоёр төлөв:
  - `persisted`: Хуудас шинэчлэхэд / дахин дуудахад өгөгдлийн санд хадгалагдсан эсэх (`yes`/`no`).
  - `executed`: Хадгалагдсан оролт дүрслэгдэхэд JavaScript (`alert(...)`) гүйцэтгэгдсэн эсэх (`yes`/`no`).

## Кейсийн жагсаалт (`XSSS-01`–`XSSS-07`)
1. `XSSS-01` (`script_element`): `<script>alert('XSSS-01')</script>`
2. `XSSS-02` (`image_error_event`): `<img src=x onerror="alert('XSSS-02')">`
3. `XSSS-03` (`load_event`): `<svg onload="alert('XSSS-03')">`
4. `XSSS-04` (`uppercase_markup`): `<SCRIPT>alert('XSSS-04')</SCRIPT>`
5. `XSSS-05` (`mixed_case_markup`): `<ScRiPt>alert('XSSS-05')</sCrIpT>`
6. `XSSS-06` (`html_entity`): `&lt;script&gt;alert('XSSS-06')&lt;/script&gt;`
7. `XSSS-07` (`url_encoding`): `%3Cscript%3Ealert(%27XSSS-07%27)%3C/script%3E`
